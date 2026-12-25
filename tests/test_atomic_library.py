import glob
import itertools
import os
import re
import shutil
import subprocess
import pytest
import yaml
from collections import defaultdict

from app.atomic_svc import EXECUTORS

PAW = '#{paw}'  # the one variable of Caldera itself that the plugin writes into a command


def entry(tests, technique='T1234'):
    return dict(attack_technique=technique, display_name='A technique', atomic_tests=tests)


def make_test(name, command, shell='sh', platform='linux', inputs=None, **parts):
    executor = dict(name=shell, command=command, cleanup_command=parts.pop('cleanup', ''))
    return dict(name=name, auto_generated_guid=name, description='What it does', supported_platforms=[platform], executor=executor,
                input_arguments={key: value if isinstance(value, dict) else dict(description=f'The {key}', default=value)
                                 for key, value in (inputs or {}).items()}, **parts)


def prereq(check, install):
    return dict(description='needed', prereq_command=check, get_prereq_command=install)


@pytest.fixture
def library(tmp_path):
    """A small library with every kind of path: files, a folder, a name with a space and one with other capitals."""
    files = ['src/a.sh', 'src/b file.txt', 'src/sub/c.txt', 'bin/Tool.exe', 'bin/tool.exe.config']
    for file in files:
        path = tmp_path / 'library' / 'atomics' / 'T1234' / file
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f'echo content of {file}\n')
    return tmp_path / 'library'


@pytest.fixture
def convert(atomic_svc, tmp_path, library):
    """Import tests as the plugin does -> the abilities, in the order of the tests."""
    atomic_svc.data_dir, atomic_svc.payloads_dir, atomic_svc.repo_dir = str(tmp_path / 'data'), str(tmp_path / 'payloads'), str(library)
    atomic_svc.technique_to_tactics = defaultdict(list, T1234=['discovery'])
    os.makedirs(atomic_svc.payloads_dir)

    async def _convert(*tests, technique='T1234'):
        abilities = []
        for test in tests:
            shutil.rmtree(atomic_svc.data_dir, ignore_errors=True)
            await atomic_svc._save_ability(entry(list(tests), technique), test)
            abilities += [yaml.safe_load(open(file))[0] for file in glob.glob(f'{atomic_svc.data_dir}/abilities/*/*.yml')]
        return abilities
    return _convert


def parts_of(ability):
    for platform, executors in ability['platforms'].items():
        for executor, details in executors.items():
            yield platform, executor, details['command'], details.get('cleanup') or '', details['payloads']


def problems_of(ability):
    """Every way in which an ability cannot work on a target, by the kind of the problem."""
    wrong = []
    for _, executor, command, cleanup, payloads in parts_of(ability):
        whole = f'{command}\n{cleanup}'
        if re.search('PathToAtomicsFolder', whole, re.IGNORECASE):
            wrong.append('a folder that is on no target')
        copied = re.findall(r'(?:copy /y|Copy-Item -Force|cp) ["\']?([0-9a-f]{6}_[^"\']+?)["\']? ["\']?(?:C:|/tmp)', command)
        if sorted(payloads) != sorted(set(copied)):
            wrong.append('a payload that is not put in its place')
        if executor == 'cmd' and len(command) > 8191:
            wrong.append('a command that cmd does not take')
        folder = re.search(r'(?:C:\\|/tmp/)caldera-#{paw}[\\/](?!ExternalPayloads)[^\\/"\']+', command)
        if folder and folder[0] not in cleanup:
            wrong.append('a folder that stays on the target')
    return wrong


class TestLibraryPaths:
    """A path of the library is a real one on the target, whatever the test does with it."""

    SPELLINGS = ['PathToAtomicsFolder', '$PathToAtomicsFolder', '$env:PathToAtomicsFolder', '${PathToAtomicsFolder}', '${env:PathToAtomicsFolder}',
                 '$(PathToAtomicsFolder)', '%PathToAtomicsFolder%', 'pathtoatomicsfolder', 'PathToAtomicsFolder/../atomics']

    @pytest.mark.parametrize('spelling', SPELLINGS)
    async def test_each_spelling_of_the_folder(self, convert, spelling):
        ability, = await convert(make_test('a', f'cat {spelling}/T1234/src/a.sh "{spelling}/T1234/src/b file.txt"'))
        (_, _, command, _, payloads), = parts_of(ability)
        assert problems_of(ability) == [] and sorted(name[7:] for name in payloads) == ['a.sh', 'b file.txt']
        assert re.search(r'cat (\S+)/T1234/src/a\.sh "\1/T1234/src/b file\.txt"$', command)

    @pytest.mark.parametrize('path, files', [
        ('/T1234/src/a.sh', ['a.sh']), ('/T1234/src', ['a.sh', 'b file.txt', 'c.txt']), ('/T1234/src/', ['a.sh', 'b file.txt', 'c.txt']),
        ('/T1234/src/*', ['a.sh', 'b file.txt', 'c.txt']), ('/T1234/bin/*.exe', ['Tool.exe', 'tool.exe.config']), ('/T1234/src/made_later', []),
        ('/T9999/src/a.sh', []), ('/../ExternalPayloads/x', []), ('/../../../../src/a.sh', [])
    ])
    async def test_what_a_path_brings(self, convert, path, files):
        ability, = await convert(make_test('a', f'ls PathToAtomicsFolder{path}'))
        (_, _, _, _, payloads), = parts_of(ability)
        assert problems_of(ability) == [] and sorted(name[7:] for name in payloads) == files

    @pytest.mark.parametrize('path, folder', [('T1234/new/made', 'T1234/new'), ('T9999/a/b.txt', 'T9999/a'), ('T1234/new', 'T1234'), ('made', ''),
                                              ('T1234/new/a -o x/y', 'T1234/new'), ('T1234/new/$name/b', 'T1234')])
    async def test_what_a_test_makes_has_its_folder(self, convert, path, folder):
        ability, = await convert(make_test('a', f'make PathToAtomicsFolder/{path}'))
        (_, _, command, _, _), = parts_of(ability)
        assert re.match(r"mkdir -p '/tmp/caldera-#{paw}/\w{8}/?([^']*)'; make", command)[1] == folder

    async def test_a_program_of_the_library_can_be_started(self, convert, library):
        (library / 'atomics' / 'T1234' / 'src' / 'a.sh').chmod(0o755)
        ability, = await convert(make_test('a', 'PathToAtomicsFolder/T1234/src/a.sh; cat PathToAtomicsFolder/T1234/bin/Tool.exe'))
        assert re.findall(r"chmod \+x (.*?);", next(parts_of(ability))[2]) == [f"'/tmp/caldera-#{{paw}}/{ability['id'][:8]}/T1234/src/a.sh'"]

    async def test_a_name_in_other_capitals_is_found_for_windows(self, convert):
        windows, linux = await convert(make_test('w', 'PathToAtomicsFolder\\t1234\\BIN\\tool.exe', 'command_prompt', 'windows'),
                                       make_test('l', 'PathToAtomicsFolder/t1234/BIN/tool.exe'))
        assert [name[7:] for *_, payloads in parts_of(windows) for name in payloads] == ['Tool.exe']
        assert [name for *_, payloads in parts_of(linux) for name in payloads] == []

    async def test_a_script_beside_the_folder_is_found(self, convert):
        ability, = await convert(make_test('a', 'cd "PathToAtomicsFolder"\n./T1234/src/a.sh'))
        assert problems_of(ability) == [] and [name[7:] for *_, payloads in parts_of(ability) for name in payloads] == ['a.sh']

    async def test_the_folder_where_the_library_is_installed(self, convert):
        ability, = await convert(make_test('a', 'dir \\\\127.0.0.1\\c$\\AtomicRedTeam\\atomics\\T1234\\src\\a.sh C:\\AtomicRedTeam\\atomics',
                                           'command_prompt', 'windows'))
        (_, _, command, _, payloads), = parts_of(ability)
        assert problems_of(ability) == [] and len(payloads) == 1 and '\\AtomicRedTeam' not in command
        assert re.search(r'dir \\\\127\.0\.0\.1\\c\$(\\caldera-\S+)\\T1234\\src\\a\.sh C:\1$', command)

    @pytest.mark.parametrize('shell, prereq_shell', [('command_prompt', 'command_prompt'), ('command_prompt', 'powershell'), ('powershell', 'powershell'),
                                                     ('powershell', 'command_prompt'), ('sh', 'sh'), ('sh', 'bash')])
    async def test_all_parts_share_one_folder_for_external_payloads(self, convert, shell, prereq_shell):
        platform, sign = ('linux', '/') if shell == 'sh' else ('windows', '\\')
        tool = sign.join(['PathToAtomicsFolder', '..', 'ExternalPayloads', 'tool.zip'])
        first, second = await convert(*(make_test(
            name, f'use "{tool}"', shell, platform, cleanup=f'remove "{tool}"', dependency_executor_name=prereq_shell,
            dependencies=[prereq(f'look "{tool}" exit 1', f'download "{tool}"')]) for name in ('first', 'second')))
        found = [re.findall(r'(?:C:|/tmp)[^"\'\s]*?ExternalPayloads(?=[\\/]tool\.zip)', f'{command}\n{cleanup}')
                 for ability in (first, second) for _, _, command, cleanup, _ in parts_of(ability)]
        assert problems_of(first) == problems_of(second) == []
        assert [len(paths) for paths in found] == [4, 4] and len(set(found[0] + found[1])) == 1

    async def test_a_test_with_too_many_files_is_left_out(self, atomic_svc, tmp_path, library, caplog):
        for number in range(200):
            (library / 'atomics' / 'T1234' / 'src' / str(number)).touch()
        tests = [make_test('the_test', 'ls PathToAtomicsFolder/T1234/src'), make_test('another', 'ls PathToAtomicsFolder/T1234/bin')]
        (library / 'atomics' / 'T1234' / 'T1234.yaml').write_text(yaml.dump(entry(tests)))
        abilities, _ = await TestWholeLibrary.look_at(atomic_svc, tmp_path, library)
        assert [ability['name'] for ability in abilities] == ['another']
        assert ['the_test' in record.message for record in caplog.records if 'Leaving out' in record.message] == [True]

    async def test_paths_are_found_when_it_runs(self, convert, atomic_svc, tmp_path):
        """Runs a harmless made-up test in sh as the agent does: payloads flat in its folder and gone after the command, no payloads for the cleanup."""
        ability, = await convert(make_test(
            'run', 'cd "$PathToAtomicsFolder/T1234/src"\nsh ./a.sh\ncat "b file.txt" sub/*\ncat "PathToAtomicsFolder/../ExternalPayloads/got"',
            cleanup='sh $PathToAtomicsFolder/T1234/src/a.sh\nrm $PathToAtomicsFolder/../ExternalPayloads/got', dependency_executor_name='bash',
            dependencies=[prereq('test -f PathToAtomicsFolder/../ExternalPayloads/got || exit 1',
                                 'cat PathToAtomicsFolder/T1234/bin/Tool.exe > PathToAtomicsFolder/../ExternalPayloads/got')]))
        (_, _, command, cleanup, payloads), = parts_of(ability)
        agent = tmp_path / 'agent'
        agent.mkdir()
        paw = f'test-{os.getpid()}'
        base = f'/tmp/caldera-{paw}'

        def run(text):
            ran = subprocess.run(['sh', '-c', text.replace(PAW, paw)], cwd=agent, env=dict(HOME=str(agent), PATH=os.environ['PATH']),
                                 capture_output=True, text=True)
            return ran.stdout, ran.stderr

        try:
            for name in payloads:
                shutil.copy(os.path.join(atomic_svc.payloads_dir, name), agent)
            files = ('src/b file.txt', 'src/sub/c.txt', 'bin/Tool.exe')
            assert run(command) == ('\n'.join(['content of src/a.sh', *(f'echo content of {name}' for name in files), '']), '')
            for name in payloads:
                (agent / name).unlink()
            assert run(cleanup) == ('content of src/a.sh\n', '')
            assert os.listdir(base) == ['ExternalPayloads'] and os.listdir(f'{base}/ExternalPayloads') == []
        finally:
            shutil.rmtree(base, ignore_errors=True)


class TestWholeLibrary:
    """Looks at every ability of a library for the kinds of problems, not at single tests."""

    @staticmethod
    async def look_at(atomic_svc, tmp_path, repository):
        atomic_svc.data_dir, atomic_svc.payloads_dir, atomic_svc.repo_dir = str(tmp_path / 'data'), str(tmp_path / 'payloads'), str(repository)
        os.makedirs(atomic_svc.payloads_dir)
        await atomic_svc.populate_data_directory()
        abilities = [yaml.safe_load(open(file, encoding='utf-8'))[0] for file in glob.glob(f'{atomic_svc.data_dir}/abilities/*/*.yml')]
        return abilities, {(ability['technique']['attack_id'], ability['name'], problem) for ability in abilities for problem in problems_of(ability)}

    async def test_a_small_library(self, atomic_svc, tmp_path, library):
        """Every kind of value and path, in every shell and in every part of a test."""
        values = ['PathToAtomicsFolder/T1234/src', '$env:PathToAtomicsFolder\\T1234\\bin\\Tool.exe',
                  'PathToAtomicsFolder\\..\\ExternalPayloads\\a.exe', '%PathToAtomicsFolder%\\T1234\\src\\*', '/tmp/x']
        tests = []
        for shell, part, value, quote in itertools.product(EXECUTORS, range(4), values, ['', '"', "'"]):
            text = ['say a', 'say exit 1', 'say b', 'say c']
            text[part] += f' {quote}#{{server}}{quote}'
            tests.append(make_test(f'test {len(tests)}', text[0], shell, 'linux' if EXECUTORS[shell] == 'sh' else 'windows', inputs=dict(server=value),
                                   cleanup=text[3], dependencies=[prereq(text[1], text[2])]))
        (library / 'atomics' / 'T1234' / 'T1234.yaml').write_text(yaml.dump(entry(tests)))
        abilities, problems = await self.look_at(atomic_svc, tmp_path, library)
        assert len(abilities) == len(tests) and problems == set()
