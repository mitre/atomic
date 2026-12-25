import glob
import itertools
import os
import re
import shutil
import subprocess
import pytest
import yaml
from collections import defaultdict

from app.atomic_svc import EXECUTORS, RE_VARIABLE

REPOSITORY = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data', 'atomic-red-team')
PAW = '#{paw}'  # the one variable of Caldera itself that the plugin writes into a command
OWN_VARIABLE = re.compile(r'atomic\.[\w.-]+')
SHOWN_AS_EXAMPLE = re.compile(r'(?i)[\\/]path[\\/]to[\\/]|@(?:contoso|example|yourdomain)\.|\bReplaceWith|(?<![$\w])domain\\\\?\w')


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
        in_command, in_cleanup = ({name for _, name in RE_VARIABLE.findall(text)} - {'paw'} for text in (command, cleanup))
        if in_cleanup - in_command:
            wrong.append('a variable that only the cleanup has')
        wrong += [f'a variable without the name of the plugin: {name}' for name in in_command | in_cleanup if not OWN_VARIABLE.fullmatch(name)]
        wrong += [f'a variable that is not explained: {name}' for name in in_command | in_cleanup if f'{name}:' not in ability['description']]
        if SHOWN_AS_EXAMPLE.search(whole):
            wrong.append('a value that is only an example')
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


class TestMadeUpInputs:
    """An input with nothing but an example is a variable. One that works as it is stays filled in."""

    @pytest.mark.parametrize('name, value', [
        ('script', '/path/to/script'), ('file', 'C:\\path\\to\\file.txt'), ('tool', 'C:\\Path\\Tool.exe'), ('domain', 'target.example.com'),
        ('user', 'jonh@contoso.com'), ('user_name', 'DOMAIN\\Administrator'), ('mail', 'someone@yourdomain.com'), ('account_id', 'XXXXXXXX'),
        ('hook', 'https://hooks.example/ReplaceWithYourKey'), ('remote_host', 'victim-host'), ('computer_name', 'computer1'), ('dc', '10.0.1.14'),
        ('source', '[User specified]'), ('image_id', 'ami-12345678'), ('ntlm', 'cc36not0a0hash'), ('domain', 'example'),
        ('project-id', 'some-project-1'), ('token', None), ('server', None), ('payload', None)
    ])
    async def test_an_example_is_a_variable(self, convert, name, value):
        ability, = await convert(make_test('a', f'use #{{{name}}}', inputs={name: value}, cleanup=f'undo #{{{name}}}'))
        (_, _, command, cleanup, _), = parts_of(ability)
        assert (command, cleanup) == (f'use #{{atomic.T1234.{name}}}', f'undo #{{atomic.T1234.{name}}}')
        assert problems_of(ability) == [] and (value is None or value in ability['description'])

    @pytest.mark.parametrize('name, value', [
        ('file', '/tmp/file.txt'), ('file', '%TEMP%\\file.txt'), ('user', '$env:USERNAME'), ('host', 'localhost'), ('host', '127.0.0.1'), ('ip', '8.8.8.8'),
        ('key', 'HKCU:\\Software\\Test'), ('user_name', 'art-user'), ('password', 'P@ssw0rd1'), ('url', 'https://example.com/'), ('remote_url', 'https://github.com/a/b'),
        ('file', '/tmp/victim.test'), ('path', '/etc/passwd'), ('template', '/tmp/art.XXXXXXXX'), ('port', 8080), ('empty', ''), ('note', 'READ_YOUR_FILES.txt'),
        ('source', 'PathToAtomicsFolder/T1234/src/a.sh')
    ])
    async def test_a_value_that_works_stays(self, convert, name, value):
        ability, = await convert(make_test('a', f'use #{{{name}}}', inputs={name: value}))
        (_, _, command, _, _), = parts_of(ability)
        assert [variable for _, variable in RE_VARIABLE.findall(command) if variable != 'paw'] == []
        assert ability['description'] == 'What it does' and problems_of(ability) == []

    async def test_an_input_that_is_not_needed_is_left_empty(self, convert):
        ability, = await convert(make_test('a', 'tool #{args} -v', inputs=dict(args=dict(description='Optional arguments', default=None))))
        assert [command for _, _, command, _, _ in parts_of(ability)] == ['tool  -v']

    async def test_what_belongs_to_a_made_up_account_goes_with_it(self, convert):
        inputs = dict(host='victim-host', user='art', password='P@ssw0rd1')
        there, here, new = await convert(
            make_test('there', 'login #{user}@#{host} #{password}', inputs=inputs),
            make_test('here', 'login #{user} #{password}', inputs=dict(inputs, host='localhost')),
            make_test('new', 'add #{host} #{password}', inputs=dict(inputs, password=dict(description='Password of the created user', default='P@ssw0rd1'))))
        assert [command for ability in (there, here, new) for _, _, command, _, _ in parts_of(ability)] == [
            'login #{atomic.T1234.user}@#{atomic.T1234.host} #{atomic.T1234.password}', 'login art P@ssw0rd1', 'add #{atomic.T1234.host} P@ssw0rd1']

    async def test_an_example_in_another_value_is_replaced_there(self, convert):
        inputs = {'project-id': 'some-project-1', 'mail': 'art-account@some-project-1.iam.cloud', 'file': '/tmp/some-project-1'}
        ability, = await convert(make_test('a', 'use #{mail} #{file} #{name}@#{project-id}', inputs=dict(inputs, name='art-account')))
        assert [command for _, _, command, _, _ in parts_of(ability)] == [
            'use art-account@#{atomic.T1234.project-id}.iam.cloud /tmp/some-project-1 art-account@#{atomic.T1234.project-id}']

    async def test_an_input_with_the_same_word_as_an_example_stays(self, convert):
        """The passphrase of a local file is not the user on another computer, also if the library calls both the same."""
        ability, = await convert(make_test('a', 'lock #{password} | login #{user}@#{domain}', inputs=dict(password='atomic', user='atomic', domain='target.example.com')))
        assert next(parts_of(ability))[2] == 'lock atomic | login #{atomic.T1234.user}@#{atomic.T1234.domain}'

    async def test_two_tests_share_a_variable_only_if_one_value_can_serve_both(self, convert):
        first, same, other = await convert(*(make_test(name, 'use #{user} #{password}', inputs=dict(user=user, password='P@ssw0rd1'))
                                             for name, user in (('first', 'DOMAIN\\one'), ('same', 'DOMAIN\\one'), ('other', 'two@contoso.com'))))
        elsewhere, = await convert(make_test('elsewhere', 'use #{user}', inputs=dict(user='DOMAIN\\one')), technique='T1235')
        first, same, other, elsewhere = (next(parts_of(ability))[2] for ability in (first, same, other, elsewhere))
        assert first == same
        assert not set(RE_VARIABLE.findall(first)) & set(RE_VARIABLE.findall(other)) and not set(RE_VARIABLE.findall(first)) & set(RE_VARIABLE.findall(elsewhere))

    async def test_an_example_without_an_input(self, convert):
        ability, = await convert(make_test('a', 'cat /path/to/* > /tmp/x\ncloud --subnet-id subnet-XXXXXXXXXXXX\nmktemp /tmp/art-XXXXXXXX', cleanup='rm /path/to/*'))
        (_, _, command, cleanup, _), = parts_of(ability)
        assert (command, cleanup) == ('cat #{atomic.T1234.path_to} > /tmp/x; cloud --subnet-id #{atomic.T1234.subnet}; mktemp /tmp/art-XXXXXXXX', 'rm #{atomic.T1234.path_to}')
        assert problems_of(ability) == []

    async def test_an_example_in_a_prerequisite_is_the_same_variable(self, convert):
        ability, = await convert(make_test('a', 'cat /path/to/x', dependencies=[prereq('test -f /path/to/x || exit 1', 'touch /path/to/x')]))
        command = next(parts_of(ability))[2]
        assert command.count('#{atomic.T1234.path_to_x}') == 3 and problems_of(ability) == []

    async def test_a_private_address_stays_in_a_scan(self, convert):
        scan, other = await convert(*(make_test(name, 'use #{host}', inputs=dict(host='192.168.1.1')) for name in ('Scan the ports', 'other')))
        assert [next(parts_of(ability))[2] for ability in (scan, other)] == ['use 192.168.1.1', 'use #{atomic.T1234.host}']

    async def test_a_variable_has_no_sign_with_a_meaning_for_core(self, convert):
        """Core reads what stands in [ ] as a limit."""
        ability, = await convert(make_test('a', 'use #{the [first] user}', inputs={'the [first] user': 'DOMAIN\\user'}))
        assert next(parts_of(ability))[2] == 'use #{atomic.T1234.the__first__user}'

    @pytest.mark.parametrize('shell', ['sh', 'powershell', 'command_prompt'])
    async def test_a_variable_of_the_cleanup_gets_its_value(self, convert, shell):
        """Core gives a cleanup only the values that the command had."""
        ability, = await convert(make_test('a', 'use it', shell, 'windows', inputs=dict(host='victim-host'), cleanup='undo #{host}'))
        assert problems_of(ability) == [] and next(parts_of(ability))[2].endswith('use it')

    async def test_the_id_of_an_ability_is_that_of_its_test(self, convert):
        ability, = await convert(make_test('a', 'use #{user}', inputs=dict(user='DOMAIN\\user')))
        assert ability['id'] == '657600adf7babfcb908c2b1074e01262'


class TestWholeLibrary:
    """Looks at every ability of a library for the kinds of problems, not at single tests."""

    AT_LEAST = 1614  # automated tests in the library of August 2024; it only grows

    @staticmethod
    async def look_at(atomic_svc, tmp_path, repository):
        atomic_svc.data_dir, atomic_svc.payloads_dir, atomic_svc.repo_dir = str(tmp_path / 'data'), str(tmp_path / 'payloads'), str(repository)
        os.makedirs(atomic_svc.payloads_dir)
        await atomic_svc.populate_data_directory()
        abilities = [yaml.safe_load(open(file, encoding='utf-8'))[0] for file in glob.glob(f'{atomic_svc.data_dir}/abilities/*/*.yml')]
        return abilities, {(ability['technique']['attack_id'], ability['name'], problem) for ability in abilities for problem in problems_of(ability)}

    async def test_a_small_library(self, atomic_svc, tmp_path, library):
        """Every kind of value and path, in every shell and in every part of a test."""
        values = ['/path/to/x', 'DOMAIN\\user', None, 'PathToAtomicsFolder/T1234/src', '$env:PathToAtomicsFolder\\T1234\\bin\\Tool.exe',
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

    async def test_the_library_on_disk(self, atomic_svc, tmp_path):
        if not glob.glob(os.path.join(REPOSITORY, 'atomics', 'T*', 'T*.yaml')):
            pytest.skip('Atomic Red Team was not downloaded')
        abilities, problems = await self.look_at(atomic_svc, tmp_path, REPOSITORY)
        assert len(abilities) >= self.AT_LEAST and problems == set()
