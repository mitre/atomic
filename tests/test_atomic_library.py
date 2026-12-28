import errno
import functools
import glob
import hashlib
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import pytest
import yaml
from collections import defaultdict
from pathlib import Path

import app.atomic_svc as atomic_svc_module
import hook
from app.atomic_inputs import ACCOUNT, COMPUTER, SECRET
from app.atomic_library import MAX_FILES
from app.atomic_svc import ABILITIES, COMPLETE, EXECUTORS, RE_VARIABLE, UNFINISHED

REPOSITORY = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data', 'atomic-red-team')
PAW = '#{paw}'  # the one variable of Caldera itself that the plugin writes into a command
OWN_VARIABLE = re.compile(r'atomic\.[\w.-]+')
SHOWN_AS_EXAMPLE = re.compile(r'''(?ix) [\\/]path[\\/]to(?![\w-]) | [\\/]your[\\/]path(?![\w-]) | @(?:contoso|example|(?:my|your)?domain)\.
                                  | \bReplaceWith | (?<![$\w])domain\\\\?\w | -X{6,}\b | (?<![\w.])X{8,}\b | \bvictim-host\b
                                  | \byour[-_]?(?:domain|company|tenant|host|server|user|account|password|key|token|api|bucket|email)(?![a-z])
                                  | <(?:ip|(?:your|insert)[ _-][\w -]+)>''')
FOLDER = re.compile(r'(?:C:|[a-z]\$|(?<!\w))[\\/](?:tmp/)?caldera-#{paw}[\\/]([0-9a-f]{8})(?=[\\/"\'\s]|$)')  # that of an ability on the target
# The start that the plugin writes in front of a command: it names variables of the cleanup, makes folders and copies payloads
SET_UP = re.compile('(?:%s)*' % '|'.join((
    r'\(set atomic_value=#{[^}]+}\) & ', r'\$null = "#{[^}]+}"; ', ': #{[^}]+}; ',
    r'\(if not exist "[^"]+" mkdir "[^"]+"\) & ', r'copy /y "[0-9a-f]{6}_[^"]+" "[^"]+" >nul & ',
    r'New-Item -ItemType Directory -Force [^|]+\| Out-Null; ', r'Copy-Item -Force -LiteralPath [^;]+; ',
    r"mkdir -p '/tmp/caldera-[^;]+; ", r"cp '?[0-9a-f]{6}_[^;]+; ", r"chmod \+x '/tmp/caldera-[^;]+; ")))


def entry(tests, technique='T1234'):
    return dict(attack_technique=technique, display_name='A technique', atomic_tests=tests)


def make_test(name, command, shell='sh', platform='linux', inputs=None, **parts):
    executor = dict(name=shell, command=command, cleanup_command=parts.pop('cleanup', ''))
    return dict(name=name, auto_generated_guid=name, description='What it does', supported_platforms=platform.split(), executor=executor,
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
            abilities += saved_abilities(atomic_svc)
        return abilities
    return _convert


def saved_abilities(atomic_svc):
    """Return the abilities that were saved. Each one also has the folder of the library from which it was made."""
    return [dict(yaml.safe_load(Path(file).read_text(encoding='utf-8'))[0], library=os.path.join(atomic_svc.repo_dir, 'atomics'))
            for file in glob.glob(f'{atomic_svc.data_dir}/abilities/*/*.yml')]


@functools.lru_cache(maxsize=1)
def paths_in(library):
    """Return each file of a library with the name of its payload, and each folder with None. The keys are paths with a / in front."""
    paths = {}
    for folder, _, names in os.walk(library):
        here = os.path.relpath(folder, library).replace(os.sep, '/')
        paths[f'/{here}'] = None
        for name in names:
            with open(os.path.join(folder, name), 'rb') as file:
                paths[f'/{here}/{name}'] = f'{hashlib.md5(file.read(), usedforsecurity=False).hexdigest()[:6]}_{name}'
    return paths


def named_files(text, library, any_capitals):
    """
    Return the payloads of all files of the library that a text names: as a path behind the folder of the ability, also with a folder that
    holds the file, or as a path that starts with a technique. This does not use the code of the plugin.
    """
    paths = paths_in(library)
    if any_capitals:
        paths = {path.lower(): payload for path, payload in paths.items()}
    found = set()
    text = re.sub(r'''https?://[^\s"']+''', '', text)
    for start in re.finditer(r'(?<![\w.-])(?<!ExternalPayloads[\\/])(?=T\d{4}(?:\.\d{3})?[\\/"\'\s;]|T\d{4}(?:\.\d{3})?$)', text):
        path = re.sub(r'''["'](?=[\\/][\w.])''', '', text[start.end():].partition('\n')[0][:200])
        path = '/' + re.sub(r'[\\/]+', '/', path)
        path = path.lower() if any_capitals else path
        ends = [end for end in range(len(path), 0, -1) if path[:end] in paths and not re.match(r'[\w.-]', path[end:])]
        if not ends:
            continue
        path, behind = path[:ends[0]], path[ends[0]:]
        if paths[path]:
            found.add(paths[path])
        elif re.search(FOLDER.pattern + r'["\']?[\\/]+$', text[:start.start()]) and re.match(r'''/?(?:$|[\s"'*;&|<>()[{$])''', behind):
            found |= {payload for other, payload in paths.items() if payload and other.startswith(f'{path}/')}
    return found


def parts_of(ability):
    for platform, executors in ability['platforms'].items():
        for executor, details in executors.items():
            yield platform, executor, details['command'], details.get('cleanup') or '', details['payloads']


def problems_of(ability):
    """Every way in which an ability cannot work on a target, by the kind of the problem."""
    wrong = []
    for platform, executor, command, cleanup, payloads in parts_of(ability):
        whole = f'{command}\n{cleanup}'
        if re.search('PathToAtomicsFolder', whole, re.IGNORECASE):
            wrong.append('a folder that is on no target')
        if re.search(r'AtomicRedTeam[\\/]+(?:atomics|ExternalPayloads)', re.sub(r'''https?://[^\s"']+''', '', whole), re.IGNORECASE):
            wrong.append('a folder where nobody installed the library')
        if re.search(r'(?<![\w.])/tmp/caldera-|caldera-#{paw}/' if platform == 'windows' else r'[:$][\\/]+caldera-|caldera-#{paw}\\', whole):
            wrong.append('a folder for another kind of computer')
        copied = re.findall(r'(?:copy /y|Copy-Item -Force -LiteralPath|cp) ["\']?([0-9a-f]{6}_[^"\']+?)["\']? (?:-Destination )?["\']?(?:C:|/tmp)', command)
        if sorted(payloads) != sorted(set(copied)):
            wrong.append('a payload that is not put in its place')
        if len(payloads) != len(set(payloads)):
            wrong.append('a payload that comes twice')
        named = named_files(f'{SET_UP.sub("", command, count=1)}\n{cleanup}', ability['library'], platform == 'windows')
        wrong += [f'a file that the ability names and does not bring: {payload}' for payload in sorted(named - set(payloads))]
        in_command, in_cleanup = ({name for _, name in RE_VARIABLE.findall(text)} - {'paw'} for text in (command, cleanup))
        if in_cleanup - in_command:
            wrong.append('a variable that only the cleanup has')
        wrong += [f'a variable without the name of the plugin: {name}' for name in in_command | in_cleanup if not OWN_VARIABLE.fullmatch(name)]
        wrong += [f'a variable that is not explained: {name}' for name in in_command | in_cleanup if f'{name}:' not in ability['description']]
        wrong += [f'an explained variable that is not used: {name}' for name in re.findall(r'^- (atomic\.\S+):', ability['description'], re.MULTILINE)
                  if '#{%s}' % name not in whole]
        if SHOWN_AS_EXAMPLE.search(re.sub(r'mktemp[^;&|)\n]*', '', whole)):
            wrong.append('a value that is only an example')
        if executor == 'cmd' and len(command) > 8191:
            wrong.append('a command that cmd does not take')
        if re.search(r'#{(?!paw}).*]}', whole):
            wrong.append('a variable that core reads as a limit')
        folders = set(FOLDER.findall(whole))
        if folders and not FOLDER.search(cleanup):
            wrong.append('a folder that stays on the target')
        if folders - {ability['id'][:8]}:
            wrong.append('a folder of another ability')
    return wrong


class TestLibraryPaths:
    """A path of the library is a real one on the target, whatever the test does with it."""

    SPELLINGS = ['PathToAtomicsFolder', '$PathToAtomicsFolder', '$env:PathToAtomicsFolder', '${PathToAtomicsFolder}', '${env:PathToAtomicsFolder}',
                 '$(PathToAtomicsFolder)', '%PathToAtomicsFolder%', 'pathtoatomicsfolder', 'PathToAtomicsFolder/../atomics', '$($env:PathToAtomicsFolder)',
                 '!PathToAtomicsFolder!', '${PathToAtomicsFolder:-${HOME}/x}', '/tmp/AtomicRedTeam/atomics', '$HOME/AtomicRedTeam/atomics', '~/AtomicRedTeam/atomics',
                 '${HOME}/AtomicRedTeam/atomics',
                 '/home/me/AtomicRedTeam/atomics', '$home\\AtomicRedTeam\\atomics', 'C:/AtomicRedTeam/atomics', '%UserProfile%/AtomicRedTeam/atomics',
                 '/Users/me/AtomicRedTeam/atomics', '%SystemDrive%/AtomicRedTeam/atomics']

    @pytest.mark.parametrize('spelling', SPELLINGS)
    async def test_each_spelling_of_the_folder(self, convert, spelling):
        ability, = await convert(make_test('a', f'cat {spelling}/T1234/src/a.sh "{spelling}/T1234/src/b file.txt"'))
        (_, _, command, _, payloads), = parts_of(ability)
        assert problems_of(ability) == [] and sorted(name[7:] for name in payloads) == ['a.sh', 'b file.txt']
        assert re.search(r'cat (/tmp/caldera-#{paw}/\w+)/T1234/src/a\.sh "\1/T1234/src/b file\.txt"$', command)

    @pytest.mark.parametrize('path, files', [
        ('/T1234/src/a.sh', ['a.sh']), ('/T1234/src', ['a.sh', 'b file.txt', 'c.txt']), ('/T1234/src/', ['a.sh', 'b file.txt', 'c.txt']),
        ('/T1234/src/*', ['a.sh', 'b file.txt', 'c.txt']), ('/T1234/bin/*.exe', ['Tool.exe', 'tool.exe.config']), ('/T1234/src/made_later', []),
        ('/T9999/src/a.sh', []), ('/../ExternalPayloads/x', []), ('/../../../../src/a.sh', []), ('/T1234/src/ -x', ['a.sh', 'b file.txt', 'c.txt']),
        ('/T1234/src/b\\ file.txt', ['b file.txt']), ('/T1234/src/b file.txt, x', ['b file.txt']), ('/T1234/src/a.sh,x', ['a.sh']),
        ('/T1234/src/../bin/Tool.exe', ['Tool.exe']), ('/T1234/new/../bin/Tool.exe', ['Tool.exe']), ('/./T1234/./bin/Tool.exe', ['Tool.exe']),
        ('/T1234/src/{a.sh,sub}', ['a.sh', 'b file.txt', 'c.txt']), ('/T1234/src/[ab].sh', ['a.sh', 'b file.txt', 'c.txt']), ('/T1234/src/$name', ['a.sh', 'b file.txt', 'c.txt'])
    ])
    async def test_what_a_path_brings(self, convert, path, files):
        ability, = await convert(make_test('a', f'ls PathToAtomicsFolder{path}'))
        (_, _, _, _, payloads), = parts_of(ability)
        assert problems_of(ability) == [] and sorted(name[7:] for name in payloads) == files

    @pytest.mark.parametrize('text, files', [
        ('sh "$PathToAtomicsFolder"/T1234/src/a.sh', ['a.sh']), ('ls "$PathToAtomicsFolder/T1234/bin/"*', ['Tool.exe', 'tool.exe.config']),
        ('sh "$PathToAtomicsFolder/T1234"/src/a.sh', ['a.sh']), ('(ls PathToAtomicsFolder/T1234/bin/)', ['Tool.exe', 'tool.exe.config'])
    ])
    async def test_a_quote_or_a_bracket_in_a_path(self, convert, text, files):
        ability, = await convert(make_test('a', text))
        assert problems_of(ability) == [] and [name[7:] for *_, payloads in parts_of(ability) for name in payloads] == files

    @pytest.mark.parametrize('command, files', [
        ('Import-Module "$PathToAtomicsFolder\\T1234\\src\\a.sh"', ['a.sh']), ("sh -c 'PathToAtomicsFolder/T1234/src/a.sh'", ['a.sh']),
        ('run PathToAtomicsFolder/T1234/src/a.sh PathToAtomicsFolder/T1234/bin/Tool.exe', ['a.sh', 'Tool.exe'])
    ])
    async def test_every_existing_file_is_imported(self, convert, command, files):
        ability, = await convert(make_test('a', command, *(('powershell', 'windows') if '\\' in command else ('sh', 'linux'))))
        assert problems_of(ability) == [] and sorted(name[7:] for *_, payloads in parts_of(ability) for name in payloads) == sorted(files)

    @pytest.mark.parametrize('text, expected', [
        ('$x = $PathToAtomicsFolder + "\\T1234\\bin\\Tool.exe"', '$x = \'{}\' + "\\T1234\\bin\\Tool.exe"'),
        ('& (Join-Path $PathToAtomicsFolder "\\T1234\\bin\\Tool.exe")', '& (Join-Path {} "\\T1234\\bin\\Tool.exe")'),
        ('$x = $env:PathToAtomicsFolder; & "$x\\run" T1234\\bin\\Tool.exe', '$x = \'{}\'; & "$x\\run" T1234\\bin\\Tool.exe'),
        ('& "$($env:PathToAtomicsFolder)\\T1234\\bin\\Tool.exe"', '& "{}\\T1234\\bin\\Tool.exe"')
    ])
    async def test_a_folder_in_an_expression_of_powershell(self, convert, text, expected):
        ability, = await convert(make_test('a', text, 'powershell', 'windows'))
        (_, _, command, _, payloads), = parts_of(ability)
        assert command.endswith('; ' + expected.format(f'C:\\caldera-#{{paw}}\\{ability["id"][:8]}')) and [name[7:] for name in payloads] == ['Tool.exe']

    async def test_a_folder_in_a_list_of_powershell(self, convert):
        ability, = await convert(make_test('a', "cat ([IO.Path]::Combine($env:PathToAtomicsFolder, 'x'))", 'powershell', 'windows'))
        assert next(parts_of(ability))[2].endswith("Combine('C:\\caldera-#{paw}\\%s', 'x'))" % ability['id'][:8])

    @pytest.mark.parametrize('text, warned', [
        ('type "%X%\\T1234\\bin\\Tool.exe"', True), ('type "%X%\\t1234\\BIN\\tool.exe"', True),
        ('Join-Path $env:PathToAtomicsFolder T1234 bin Tool.exe', True), ("[IO.Path]::Combine($env:PathToAtomicsFolder,'T1234','bin','Tool.exe')", True),
        ('type T1234 Tool.exe', False), ('type PathToAtomicsFolder\\T1234\\new & type Tool.exe', False),
        ('type "https://a.b/atomics/T1234/bin/Tool.exe"', False), ('type "%X%\\T1234\\bin\\new.exe"', False),
        ('type "PathToAtomicsFolder\\..\\ExternalPayloads\\T1234\\bin\\Tool.exe"', False), ('type "PathToAtomicsFolder\\T1234\\bin\\Tool.exe"', False)
    ])
    async def test_a_file_that_is_named_in_an_unknown_way_gets_a_warning(self, convert, caplog, text, warned):
        await convert(make_test('the_test', text, 'command_prompt', 'windows'))
        assert [('the_test' in record.message, 'T1234/bin/Tool.exe' in record.message) for record in caplog.records] == [(True, True)] * warned

    async def test_a_file_with_an_odd_name_is_sent_or_gets_a_warning(self, convert, library, caplog):
        """No name of a file gets lost without a word."""
        names = [f'x{sign}y.txt' for sign in ' !#$%&\'()+,;=@[]^`{}~'] + ['.hidden', 'gr\u00f6\u00dfe.txt', 'no_ending', '-x', 'x.txt.bak']
        for name in names:
            (library / 'atomics' / 'T1234' / 'bin' / name).write_text(name)
            for quote in {'"', "'"} - set(name):
                caplog.clear()
                ability, = await convert(make_test('the_test', f'cat {quote}PathToAtomicsFolder/T1234/bin/{name}{quote}'))
                sent = {payload[7:] for *_, payloads in parts_of(ability) for payload in payloads}
                assert name in sent or f'T1234/bin/{name} ' in caplog.text, (name, quote)
            (library / 'atomics' / 'T1234' / 'bin' / name).unlink()

    async def test_a_folder_is_left_with_dots(self, convert):
        ability, = await convert(make_test('a', 'cat PathToAtomicsFolder/T1234/new/../../../ExternalPayloads/x'))
        command = next(parts_of(ability))[2]
        assert re.match(r"mkdir -p '/tmp/caldera-#{paw}/ExternalPayloads' '/tmp/caldera-#{paw}/\w{8}/T1234/new'; cat", command) and problems_of(ability) == []

    async def test_the_external_payloads_behind_dots_in_other_capitals(self, convert):
        ability, = await convert(make_test('a', 'type PathToAtomicsFolder\\T1234\\new\\..\\..\\..\\externalpayloads\\x', 'command_prompt', 'windows'))
        assert '(if not exist "C:\\caldera-#{paw}\\ExternalPayloads" mkdir' in next(parts_of(ability))[2]

    async def test_a_link_is_followed_only_inside_of_the_library(self, atomic_svc, convert, tmp_path, library, caplog):
        folder = library / 'atomics' / 'T1234' / 'links'
        folder.mkdir()
        (tmp_path / 'secret').write_text('of the server')
        (library / 'atomics-other').mkdir()
        (library / 'atomics-other' / 'x').write_text('beside the library')
        for name, goal in (('nowhere', 'nothing'), ('outside', tmp_path / 'secret'), ('inside', '../src/a.sh'), ('out', tmp_path), ('beside', '../../../atomics-other/x')):
            (folder / name).symlink_to(goal)
        for text in ('links', 'links/*', 'links/outside', 'links/nowhere', 'links/out/secret', 'links/beside'):
            caplog.clear()
            ability, = await convert(make_test('the_test', f'ls PathToAtomicsFolder/T1234/{text}'))
            assert [name[7:] for *_, payloads in parts_of(ability) for name in payloads] == ['inside'] * (text in ('links', 'links/*'))
            assert all('the_test' in record.message for record in caplog.records) and caplog.records
        payload, = os.listdir(atomic_svc.payloads_dir)
        payload = os.path.join(atomic_svc.payloads_dir, payload)
        assert not os.path.islink(payload) and Path(payload).read_text() == 'echo content of src/a.sh\n'

    async def test_the_same_file_twice_is_one_payload(self, convert, library):
        shutil.copy(library / 'atomics' / 'T1234' / 'src' / 'a.sh', library / 'atomics' / 'T1234' / 'bin' / 'a.sh')
        ability, = await convert(make_test('a', 'sh PathToAtomicsFolder/T1234/src/a.sh; sh PathToAtomicsFolder/T1234/bin/a.sh'))
        assert problems_of(ability) == [] and [name[7:] for *_, payloads in parts_of(ability) for name in payloads] == ['a.sh']

    # Start of the command, end of the cleanup, how a variable of the cleanup is named, and what stands in front of the end
    ADDED = {
        ('command_prompt', 'windows'): (
            r"""(if not exist "C:\caldera-#{paw}\ID\T1234\odd" mkdir "C:\caldera-#{paw}\ID\T1234\odd") & """
            r"""copy /y "HASH_it's.txt" "C:\caldera-#{paw}\ID\T1234\odd\it's.txt" >nul & """,
            r'cd /d C:\ & rmdir /s /q "C:\caldera-#{paw}\ID"', '(set atomic_value=%s) & ', ' & '),
        ('powershell', 'windows'): (
            r"""New-Item -ItemType Directory -Force 'C:\caldera-#{paw}\ID\T1234\odd' | Out-Null; """
            r"""Copy-Item -Force -LiteralPath 'HASH_it''s.txt' -Destination 'C:\caldera-#{paw}\ID\T1234\odd\it''s.txt'; """,
            r"""Set-Location C:\; Remove-Item -Recurse -Force -LiteralPath 'C:\caldera-#{paw}\ID' -ErrorAction Ignore""", '$null = "%s"; ', '; '),
        ('powershell', 'linux'): (
            """New-Item -ItemType Directory -Force '/tmp/caldera-#{paw}/ID/T1234/odd' | Out-Null; """
            """Copy-Item -Force -LiteralPath 'HASH_it''s.txt' -Destination '/tmp/caldera-#{paw}/ID/T1234/odd/it''s.txt'; """,
            """Set-Location /; Remove-Item -Recurse -Force -LiteralPath '/tmp/caldera-#{paw}/ID' -ErrorAction Ignore""", '$null = "%s"; ', '; '),
        ('sh', 'linux'): (
            """mkdir -p '/tmp/caldera-#{paw}/ID/T1234/odd'; cp 'HASH_it'"'"'s.txt' '/tmp/caldera-#{paw}/ID/T1234/odd/it'"'"'s.txt'; """,
            """rm -rf '/tmp/caldera-#{paw}/ID'""", ': %s; ', '; ')}

    @pytest.mark.parametrize('shell, platform', [*ADDED, ('sh', 'macos'), ('powershell', 'macos')])
    async def test_what_the_plugin_adds_to_a_test(self, convert, library, shell, platform):
        """The exact texts, because a small change can turn a command into a comment, or run a value as a command."""
        (library / 'atomics' / 'T1234' / 'odd').mkdir()
        (library / 'atomics' / 'T1234' / 'odd' / "it's.txt").write_text('x')
        ability, = await convert(make_test('a', 'use it', shell, platform, inputs=dict(host='victim-host'), cleanup='undo #{host} PathToAtomicsFolder/T1234/odd'))
        (_, _, command, cleanup, (payload,)), = parts_of(ability)
        start, end, mention, between = (text.replace('ID', ability['id'][:8]).replace('HASH', payload[:6]) for text in self.ADDED[shell, platform.replace('macos', 'linux')])
        assert command == mention % '#{atomic.T1234.host}' + start + 'use it'
        assert cleanup.endswith(f'T1234/odd{between}{end}')

    @pytest.mark.parametrize('shell, cleanup, expected', [
        ('sh', 'find /tmp/x -exec ls {} \\;', 'find /tmp/x -exec ls {} \\;; '), ('sh', 'ls;', 'ls; '), ('sh', 'ls &', 'ls & '), ('sh', '', ''),
        ('sh', 'test -f x || exit 0\nls', '( test -f x || exit 0; ls ); '), ('command_prompt', 'if exist x del x', '( if exist x del x ) & '),
        ('command_prompt', 'IF exist x del x', '( IF exist x del x ) & '),
        ('command_prompt', 'dir\n@for %a in (1 2) do del %a', '( dir && @for %a in (1 2) do del %a ) & '), ('command_prompt', 'del if.txt', 'del if.txt & '),
        ('powershell', 'ls;', 'ls; ')
    ])
    async def test_the_folder_is_removed_whatever_the_cleanup_ends_with(self, convert, shell, cleanup, expected):
        ability, = await convert(make_test('a', 'ls PathToAtomicsFolder/T1234/bin', shell, 'linux' if shell == 'sh' else 'windows', cleanup=cleanup))
        assert re.split('(?=rm -rf|cd /d|Set-Location)', next(parts_of(ability))[3])[0] == expected

    @pytest.mark.parametrize('path, folder', [('T1234/new/made', 'T1234/new'), ('T9999/a/b.txt', 'T9999/a'), ('T1234/new', 'T1234'), ('made', ''),
                                              ('T1234/new/a -o x/y', 'T1234/new'), ('T1234/new/$name/b', 'T1234')])
    async def test_what_a_test_makes_has_its_folder(self, convert, path, folder):
        ability, = await convert(make_test('a', f'make PathToAtomicsFolder/{path}'))
        (_, _, command, _, _), = parts_of(ability)
        assert re.match(r"mkdir -p '/tmp/caldera-#{paw}/\w{8}/?([^']*)'; make", command)[1] == folder

    async def test_two_folders_whose_names_start_the_same_are_both_made(self, convert):
        ability, = await convert(make_test('a', 'make PathToAtomicsFolder/T1234/new/x PathToAtomicsFolder/T1234/new2/x'))
        assert re.match(r"mkdir -p '[^']*/T1234/new' '[^']*/T1234/new2'; ", next(parts_of(ability))[2])

    @pytest.mark.parametrize('shell, check', [('sh', 'test -f x'), ('command_prompt', 'dir x || exit 1')])
    async def test_a_prerequisite_that_is_left_out_brings_no_files(self, convert, shell, check):
        ability, = await convert(make_test('a', 'ls', dependency_executor_name=shell, dependencies=[prereq(check, 'run PathToAtomicsFolder/T1234/src/a.sh')]))
        assert next(parts_of(ability))[2:] == ('ls', '', [])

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
        for number in range(MAX_FILES - 2):  # there are three more
            (library / 'atomics' / 'T1234' / 'src' / str(number)).touch()
        (library / 'atomics' / 'T1234' / 'full').mkdir()
        for number in range(MAX_FILES):
            (library / 'atomics' / 'T1234' / 'full' / str(number)).touch()
        tests = [make_test('the_test', 'ls PathToAtomicsFolder/T1234/src'), make_test('another', 'ls PathToAtomicsFolder/T1234/full')]
        (library / 'atomics' / 'T1234' / 'T1234.yaml').write_text(yaml.dump(entry(tests)))
        abilities, _ = await TestWholeLibrary.look_at(atomic_svc, tmp_path, library)
        assert [ability['name'] for ability in abilities] == ['another']
        assert ['the_test' in record.message for record in caplog.records if 'Leaving out' in record.message] == [True]
        readme = Path(os.path.dirname(os.path.dirname(REPOSITORY)), 'README.md').read_text(encoding='utf-8')
        assert f'more than {MAX_FILES} files' in readme

    @pytest.mark.parametrize('broken', [
        dict(input_arguments=dict(host='a text')), dict(executor=None), dict(executor=dict(name='sh')), dict(dependencies=['a text']), dict(input_arguments=['host']),
        dict(input_arguments=dict(host=dict(default='HUGE_NUMBER')))
    ])
    async def test_a_broken_test_costs_only_itself(self, atomic_svc, tmp_path, library, caplog, broken):
        tests = [make_test('first', 'use #{host}', inputs=dict(host='victim-host')), dict(make_test('the_broken_one', 'x'), **broken),
                 make_test('number', 'use #{1}', inputs={1: '/path/to/x'}), make_test('last', 'cat /path/to/x')]
        (library / 'atomics' / 'T1234' / 'T1234.yaml').write_text(yaml.dump(entry([*tests, 'no test'])).replace('HUGE_NUMBER', '0x' + 'f' * 6000))
        abilities, problems = await TestWholeLibrary.look_at(atomic_svc, tmp_path, library)
        assert {ability['name']: next(parts_of(ability))[2] for ability in abilities} == {
            'first': 'use #{atomic.T1234.host}', 'number': 'use #{atomic.T1234.1}', 'last': 'cat #{atomic.T1234.path_to_x}'} and problems == set()
        left_out = [record for record in caplog.records if 'Leaving out' in record.message]
        assert [name in record.message for name, record in zip(('the_broken_one', 'no test'), left_out)] == [True, True] and len(left_out) == 2
        assert {record.levelname for record in left_out} == {'WARNING'}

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
        ('project-id', 'some-project-1'), ('token', None), ('server', None), ('payload', None), ('file', '/your/path/here'), ('file', 'C:\\Users\\<username>\\x'),
        ('url', 'http://<ip>/x'), ('password', 'n/a'), ('key', 'YOUR_API_KEY'), ('bucket', 'your-bucket-name'), ('key', 'AKIAXXXXXXXXXXXXXXXX'), ('name', 'insert-name-here'),
        ('file', 'change_me'), ('disk', 'myDiskName'), ('blob', 'blob_example'), ('mailbox', 'o365_email_test'), ('domain', 'fabrikam'), ('tenant', 'contosocloud'),
        ('mail', 'user@domain.com'), ('mail', 'someone@mydomain.com'), ('mail', 'someone@here.example'), ('ip', '192.0.2.5'),
        ('url', 'http://198.51.100.7/x'), ('ip', '203.0.113.9'), ('host', 'victim-host:8080'), ('share', '\\\\computer\\share'), ('site', 'www.example.org'),
        ('host', 'server1.local'), ('host', 'server1.lan'), ('host', 'server1.corp'), ('host', 'server1.internal'), ('ip', '10.20.30.40'),
        ('ip', '172.16.0.5'), ('ip', '172.31.9.9'), ('ip', '192.168.7.7'), ('mail', 'someone@here.test'), ('url', 'http://here.invalid/x'),
        ('file', '~/path/to/x'), ('file', 'C:\\\\path\\\\to\\\\x'), ('object', dict(description='The user account to change', default='first.family')),
        ('volume', 'vol-0123456789abcdef0'), ('instance', 'i-1234567890abcdef0'), ('host', 'victim-host ')
    ])
    async def test_an_example_is_a_variable(self, convert, name, value):
        ability, = await convert(make_test('a', f'use #{{{name}}}', inputs={name: value}, cleanup=f'undo #{{{name}}}'))
        (_, _, command, cleanup, _), = parts_of(ability)
        assert (command, cleanup) == (f'use #{{atomic.T1234.{name}}}', f'undo #{{atomic.T1234.{name}}}')
        assert problems_of(ability) == []
        example = value['default'] if isinstance(value, dict) else value
        assert re.match(r'What it does\n\nNeeds a value for:\n- atomic', ability['description']) and (example is None or example in ability['description'])

    @pytest.mark.parametrize('name, value', [
        ('file', '/tmp/file.txt'), ('file', '%TEMP%\\file.txt'), ('user', '$env:USERNAME'), ('host', 'localhost'), ('host', '127.0.0.1'), ('ip', '8.8.8.8'),
        ('key', 'HKCU:\\Software\\Test'), ('user_name', 'art-user'), ('password', 'P@ssw0rd1'), ('url', 'https://example.com/'), ('remote_url', 'https://github.com/a/b'),
        ('file', '/tmp/victim.test'), ('path', '/etc/passwd'), ('template', '/tmp/art.XXXXXXXX'), ('port', 8080), ('empty', ''), ('note', 'READ_YOUR_FILES.txt'),
        ('source', 'PathToAtomicsFolder/T1234/src/a.sh'), ('target', 'lsass'), ('host', 'localhost:8080'), ('share', '\\\\localhost\\C$'), ('note', 'YOUR_FILES.txt'),
        ('ntlm', '0123456789abcdef0123456789ABCDEF'), ('image', 'node:18'), ('page', '<html>text</html>'), ('note_body', 'Your files are safe'), ('path', '/opt/path/tool'),
        ('ip', '172.32.0.1'), ('ip', '11.0.0.1'), ('object', 'first.family'), ('file', dict(description='List of user accounts', default='users.txt')),
        ('object', dict(description='The user account to create', default='first.family'))
    ])
    async def test_a_value_that_works_stays(self, convert, name, value):
        ability, = await convert(make_test('a', f'use #{{{name}}}', inputs={name: value}))
        (_, _, command, _, _), = parts_of(ability)
        assert [variable for _, variable in RE_VARIABLE.findall(command) if variable != 'paw'] == []
        assert ability['description'] == 'What it does' and problems_of(ability) == []

    async def test_the_description_can_tell_that_a_value_is_missing(self, convert):
        texts = {'You will need to set this': True, 'You need to set this': True, 'A valid password to authenticate with': True, 'The computer to look at': True,
                 'The process to look at': False}
        abilities = await convert(*(make_test(text, 'use #{target}', inputs=dict(target=dict(description=text, default='abc'))) for text in texts))
        assert {ability['name']: '#{atomic.' in next(parts_of(ability))[2] for ability in abilities} == texts

    async def test_a_description_on_several_lines_is_written_on_one(self, convert):
        ability, = await convert(make_test('a', 'use #{user}', inputs=dict(user=dict(description='The user\n  of the\ndomain\n', default='DOMAIN\\user'))))
        assert ability['description'].endswith('\n- atomic.T1234.user: The user of the domain (example: DOMAIN\\user)')

    async def test_a_domain_that_answers_stays_in_a_web_request(self, convert):
        *web, other = await convert(*(make_test(name, f'{name} #{{site}}', inputs=dict(site='example.com')) for name in (
            'curl', 'wget', 'iwr', 'Invoke-WebRequest', 'Invoke-RestMethod', 'ssh')))
        assert [next(parts_of(ability))[2].partition(' ')[2] for ability in web] == ['example.com'] * 5 and next(parts_of(other))[2] == 'ssh #{atomic.T1234.site}'

    async def test_an_account_that_every_computer_has_stays(self, convert):
        root, art = await convert(*(make_test(user, 'ssh #{user}@#{host}', inputs=dict(user=user, host='victim-host')) for user in ('root', 'art')))
        assert [next(parts_of(ability))[2] for ability in (root, art)] == ['ssh root@#{atomic.T1234.host}', 'ssh #{atomic.T1234.user}@#{atomic.T1234.host}']

    async def test_an_account_under_a_made_up_domain_goes_with_it(self, convert):
        ability, = await convert(make_test('a', 'use #{domain}.#{part}', inputs=dict(domain='fabrikam', part='corp')))
        assert next(parts_of(ability))[2] == 'use #{atomic.T1234.domain}.#{atomic.T1234.part}'

    async def test_a_password_that_the_test_sets_stays(self, convert):
        ability, = await convert(make_test('a', 'reset #{user} #{password}', inputs=dict(
            user='DOMAIN\\user', password=dict(description='The password that the user will be reset to', default='P@ssw0rd1'))))
        assert next(parts_of(ability))[2] == 'reset #{atomic.T1234.user} P@ssw0rd1'

    @pytest.mark.parametrize('text', ['Optional arguments', 'Additional arguments', 'Allows defining arguments', 'Arguments that might be required'])
    async def test_an_input_that_is_not_needed_is_left_empty(self, convert, text):
        ability, = await convert(make_test('a', 'tool #{args}#{more} -v', inputs=dict(args=dict(description=text, default=None), more=dict(description=text))))
        assert [command for _, _, command, _, _ in parts_of(ability)] == ['tool  -v']

    async def test_what_belongs_to_a_made_up_account_goes_with_it(self, convert):
        inputs = dict(host='victim-host', user='art', password='P@ssw0rd1')
        there, here, new = await convert(
            make_test('there', 'login #{user}@#{host} #{password}', inputs=inputs),
            make_test('here', 'login #{user} #{password}', inputs=dict(inputs, host='localhost')),
            make_test('new', 'add #{host} #{password}', inputs=dict(inputs, password=dict(description='Password of the created user', default='P@ssw0rd1'))))
        assert [command for ability in (there, here, new) for _, _, command, _, _ in parts_of(ability)] == [
            'login #{atomic.T1234.user}@#{atomic.T1234.host} #{atomic.T1234.password}', 'login art P@ssw0rd1', 'add #{atomic.T1234.host} P@ssw0rd1']

    WORDS = dict(computer=(COMPUTER, 'host hostname computer machine server dc controller ip address target node'),
                 account=(ACCOUNT, 'user username account login mailbox'),
                 secret=(SECRET, 'password pass passwd pwd hash ntlm secret credential credentials'))

    @pytest.mark.parametrize('kind, word', [(kind, word) for kind, (_, words) in WORDS.items() for word in words.split()])
    async def test_a_word_tells_what_an_input_is(self, convert, kind, word):
        """A name for a computer is made up, and so are an account and a password for that computer."""
        inputs = {word: dict(description='The computer', default='lab1')} if kind == 'computer' else {word: '0123456789abcdef0123456789abcdef', 'host': 'lab1'}
        for name in (word, f'the_{word}', f'The{word.title()}'):
            ability, = await convert(make_test('a', f'use #{{{name}}}@#{{host}}', inputs={name if key == word else key: value for key, value in inputs.items()}))
            assert next(parts_of(ability))[2].startswith(f'use #{{atomic.T1234.{name}}}@')

    def test_every_word_is_looked_at(self):
        assert {kind: set(words.split()) for kind, (_, words) in self.WORDS.items()} == {kind: known for kind, (known, _) in self.WORDS.items()}

    async def test_an_example_in_another_value_is_replaced_there(self, convert):
        inputs = {'project-id': 'some-project-1', 'mail': 'art-account@some-project-1.iam.cloud', 'file': '/tmp/some-project-1'}
        ability, = await convert(make_test('a', 'use #{mail} #{file} #{name}@#{project-id}', inputs=dict(inputs, name='art-account')))
        assert [command for _, _, command, _, _ in parts_of(ability)] == [
            'use art-account@#{atomic.T1234.project-id}.iam.cloud /tmp/some-project-1 art-account@#{atomic.T1234.project-id}']

    async def test_an_example_in_a_web_address_is_replaced_there(self, convert):
        ability, = await convert(make_test('a', 'use #{url} #{file} #{host}', inputs=dict(url='http://victim-host/x', file='/tmp/victim-host/x', host='victim-host')))
        assert next(parts_of(ability))[2] == 'use http://#{atomic.T1234.host}/x /tmp/victim-host/x #{atomic.T1234.host}'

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

    async def test_two_examples_never_have_one_variable(self, convert):
        """Whatever the names of the inputs are, also if an example stands in a command or a name looks like a numbered one."""
        tests = [make_test('one', 'use #{the user} #{the_user} #{the_user_2}', inputs={'the user': 'DOMAIN\\a', 'the_user': 'DOMAIN\\b', 'the_user_2': 'DOMAIN\\c'}),
                 make_test('two', 'use /path/to/x #{path_to_x} /path/to/* /path/to/', inputs={'path_to_x': '/path/to/y'}),
                 make_test('three', 'use #{path_to_x} /path/to/x', inputs={'path_to_x': '/path/to/y'})]
        abilities = await convert(*tests)
        one, two, three = ([name for _, name in RE_VARIABLE.findall(next(parts_of(ability))[2])] for ability in abilities)
        assert len(set(one)) == 3 and len(set(two)) == 4 and three == [two[1], two[0]] and two[1] == 'atomic.T1234.path_to_x'
        assert [problems_of(ability) for ability in abilities] == [[]] * 3

    async def test_only_used_variables_are_explained(self, convert):
        ability, = await convert(make_test('a', 'use #{user}', inputs=dict(user='DOMAIN\\user', file='/path/to/x')))
        assert 'atomic.T1234.user' in ability['description'] and 'atomic.T1234.file' not in ability['description']

    async def test_the_name_of_an_input_can_have_any_letter(self, convert):
        ability, = await convert(make_test('a', 'use #{gr\u00f6\u00dfe}', inputs={'gr\u00f6\u00dfe': '/path/to/x'}))
        assert problems_of(ability) == [] and '- atomic.T1234.gr\u00f6\u00dfe: ' in ability['description']

    @pytest.mark.parametrize('command, expected', [
        ('ls /path/top /path/tools/x', 'ls /path/top /path/tools/x'), ('ls "C:\\path\\to\\my file.txt"', 'ls "#{atomic.T1234.C_path_to_my_file.txt}"'),
        ("ls '/path/to/my dir/a b.txt' x", "ls '#{atomic.T1234.path_to_my_dir_a_b.txt}' x"), ('sh -c "/path/to/x -o y.txt"', 'sh -c "#{atomic.T1234.path_to_x} -o y.txt"'),
        ('ls /path/to', 'ls #{atomic.T1234.path_to}'), ('ls /your/path/here', 'ls #{atomic.T1234.your_path_here}'), ('ls /home/me/path/to/x', 'ls /home/me/path/to/x'),
        ('ls ~/path/to/x', 'ls #{atomic.T1234.path_to_x}'), ('ls "$HOME/path/to/x"', 'ls "#{atomic.T1234.HOME_path_to_x}"'), ('ls http://h/path/to/x', 'ls http://h/path/to/x'),
        ('ls "C:\\\\path\\\\to\\\\x"', 'ls "#{atomic.T1234.C_path_to_x}"'), ('ls C:\\\\path\\\\to\\\\x', 'ls #{atomic.T1234.C_path_to_x}')
    ])
    async def test_where_an_example_in_a_command_ends(self, convert, command, expected):
        ability, = await convert(make_test('a', command))
        assert next(parts_of(ability))[2] == expected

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
        scan, told, other = await convert(*(make_test(name, 'use #{host}', inputs=dict(host=dict(description=text, default='192.168.1.1')))
                                            for name, text in (('Scan the ports', 'x'), ('told', 'Where to scan'), ('other', 'x'))))
        assert [next(parts_of(ability))[2] for ability in (scan, told, other)] == ['use 192.168.1.1'] * 2 + ['use #{atomic.T1234.host}']

    async def test_a_variable_has_no_sign_with_a_meaning_for_core(self, convert):
        """Core reads what stands in [ ] as a limit."""
        ability, = await convert(make_test('a', 'use #{the [first] user}', inputs={'the [first] user': 'DOMAIN\\user'}))
        assert next(parts_of(ability))[2] == 'use #{atomic.T1234.the__first__user}'

    @pytest.mark.parametrize('shell', ['sh', 'powershell', 'command_prompt'])
    async def test_a_variable_of_the_cleanup_gets_its_value(self, convert, shell):
        """Core gives a cleanup only the values that the command had."""
        ability, = await convert(make_test('a', 'use it', shell, 'windows', inputs=dict(host='victim-host', user='DOMAIN\\user'), cleanup='undo #{host} #{user}'))
        assert problems_of(ability) == [] and next(parts_of(ability))[2].endswith('use it')

    @pytest.mark.parametrize('parts', [dict(command='use #{x}; ls | % {$_.a[0]}'), dict(command='ls', cleanup='rm #{x} ${a[0]}')])
    async def test_a_test_that_would_stop_the_planning_is_left_out(self, atomic_svc, tmp_path, library, caplog, parts):
        """Core takes a variable and a later ]} for a limit, and an error there ends the planning of every ability of the operation."""
        tests = [make_test('the_test', inputs=dict(x='/path/to/x'), **parts), make_test('no variable', 'ls | % {$_.a[0]}'),
                 make_test('in front', 'ls ${a[0]} #{x}', inputs=dict(x='/path/to/x')), make_test('own', 'ls PathToAtomicsFolder/T1234/src ${a[0]}')]
        (library / 'atomics' / 'T1234' / 'T1234.yaml').write_text(yaml.dump(entry(tests)))
        abilities, problems = await TestWholeLibrary.look_at(atomic_svc, tmp_path, library)
        assert {ability['name'] for ability in abilities} == {'no variable', 'in front', 'own'} and problems == set()
        assert ['"the_test"' in record.message and ']}' in record.message for record in caplog.records if 'Leaving out' in record.message] == [True]

    async def test_the_id_of_an_ability_is_that_of_its_test(self, convert):
        ability, = await convert(make_test('a', 'use #{user}', inputs=dict(user='DOMAIN\\user')))
        assert ability['id'] == '657600adf7babfcb908c2b1074e01262'


class TestWholeLibrary:
    """Looks at every ability of a library for the kinds of problems, not at single tests."""

    PLATFORMS = dict(command_prompt='windows', powershell='windows linux macos', sh='linux macos', bash='linux macos')
    AT_LEAST = 1614  # automated tests in the library of August 2024, which many servers still have. Today's has 1934

    @staticmethod
    async def look_at(atomic_svc, tmp_path, repository):
        atomic_svc.data_dir, atomic_svc.payloads_dir, atomic_svc.repo_dir = str(tmp_path / 'data'), str(tmp_path / 'payloads'), str(repository)
        os.makedirs(atomic_svc.payloads_dir)
        await atomic_svc.populate_data_directory()
        abilities = saved_abilities(atomic_svc)
        return abilities, {(ability['technique']['attack_id'], ability['name'], problem) for ability in abilities for problem in problems_of(ability)}

    async def test_a_small_library(self, atomic_svc, tmp_path, library):
        """Every kind of value and path, in every shell and in every part of a test."""
        values = ['/path/to/x', 'DOMAIN\\user', None, 'PathToAtomicsFolder/T1234/src', '$env:PathToAtomicsFolder\\T1234\\bin\\Tool.exe', '$PathToAtomicsFolder/T1234/src/ -x',
                  'PathToAtomicsFolder\\..\\ExternalPayloads\\a.exe', '%PathToAtomicsFolder%\\T1234\\src\\*', '/tmp/x', '/tmp/AtomicRedTeam/atomics/T1234/bin',
                  'C:/AtomicRedTeam/ExternalPayloads/x']
        for ending in ('dll', 'ps1', 'bat', 'py', 'c', 'yaml', 'txt'):
            (library / 'atomics' / 'T1234' / 'bin' / f'file.{ending}').write_text(ending)
        tests = []
        for shell, part, value, quote in itertools.product(EXECUTORS, range(4), values, ['', '"', "'"]):
            text = ['say a', 'say exit 1', 'say b', 'say c']
            text[part] += f' {quote}#{{server}}{quote}'
            tests.append(make_test(f'test {len(tests)}', text[0], shell, self.PLATFORMS[shell], inputs=dict(server=value),
                                   cleanup=text[3], dependencies=[prereq(text[1], text[2])]))
        (library / 'atomics' / 'T1234' / 'T1234.yaml').write_text(yaml.dump(entry(tests)))
        abilities, problems = await self.look_at(atomic_svc, tmp_path, library)
        assert len(abilities) == len(tests) and problems == set()
        assert {platform for ability in abilities for platform in ability['platforms']} == {'windows', 'linux', 'darwin'}

    async def test_the_library_on_disk(self, atomic_svc, tmp_path):
        if not glob.glob(os.path.join(REPOSITORY, 'atomics', 'T*', 'T*.yaml')):
            pytest.skip('Atomic Red Team was not downloaded')
        abilities, problems = await self.look_at(atomic_svc, tmp_path, REPOSITORY)
        assert len(abilities) >= self.AT_LEAST and problems == set()


class Killed(BaseException):
    """The process ends here. Nothing in the plugin can catch it."""


class TestOneBrokenPiece:
    """Whatever is broken in the library costs only itself, and an import that did not get to its end is done again."""

    STIX = 'atomic_red_team/enterprise-attack.json'
    WRONG = dict(text='abc', number=5, list=['abc'], dictionary=dict(abc=5), nothing=None)
    stop = None  # called before each step on the disk while an import is watched

    @pytest.fixture
    def server(self, tmp_path, library, monkeypatch):
        """A server with an empty plugin. git brings the small library, file by file -> a function that starts the server and returns its abilities."""
        (library / 'atomic_red_team').mkdir()
        tactics = [dict(type='attack-pattern', name='Découverte', external_references=[dict(source_name='mitre-attack', external_id=f'T{number}')],
                        kill_chain_phases=[dict(kill_chain_name='mitre-attack', phase_name='discovery')]) for number in (1234, 1235)]
        (library / self.STIX).write_text(json.dumps(dict(objects=tactics), ensure_ascii=False), encoding='utf-8')
        for technique in ('T1234', 'T1235'):
            tests = [make_test(f'{technique} {name}', 'use #{host} PathToAtomicsFolder/T1234/src/a.sh', inputs=dict(host='victim-host'),
                               dependencies=[prereq('test -f x || exit 1', 'touch x')]) for name in ('first', 'second')]
            (library / 'atomics' / technique).mkdir(exist_ok=True)
            (library / 'atomics' / technique / f'{technique}.yaml').write_text(yaml.dump(entry(tests, technique)))
        for folder in ('data', 'payloads'):
            (tmp_path / 'server' / 'plugins' / 'atomic' / folder).mkdir(parents=True)

        def git(command, check=False, **_):
            if command[1] == 'clone':
                if os.path.exists(command[-1]) and os.listdir(command[-1]):
                    raise subprocess.CalledProcessError(128, command)
                shutil.copytree(library, command[-1], dirs_exist_ok=True)
            return subprocess.CompletedProcess(command, 0, stdout='.git\n')  # what git says in a folder that is a checkout of its own

        async def _start():
            await hook.enable({})
            saved = [yaml.safe_load(Path(file).read_text(encoding='utf-8')) for file in glob.glob(f'{hook.data_dir}/{ABILITIES}/*/*.yml')]
            return {str(ability['name']): ability for ability, in saved}
        monkeypatch.setattr('app.atomic_svc.run', git)
        monkeypatch.chdir(tmp_path / 'server')
        return _start

    @pytest.fixture
    async def start_with(self, server, library, caplog):
        """Start a new server whose library has another content in one file -> its abilities and the warnings."""
        async def _start_with(file, content):
            keep = (library / file).read_bytes()
            (library / file).write_bytes(content)
            for folder in os.listdir(hook.data_dir):
                shutil.rmtree(os.path.join(hook.data_dir, folder))
            caplog.clear()
            abilities = await server()
            assert await server() == abilities  # nothing changes at the next start
            (library / file).write_bytes(keep)
            return abilities, [record.getMessage() for record in caplog.records if record.levelname == 'WARNING']
        return _start_with

    @pytest.mark.parametrize('content', [
        b'atomic_tests: [', b'attack_technique: T1235\ndisplay_name: x\n', b'attack_technique: T1235\ndisplay_name: x\natomic_tests: abc\n',
        b'atomic_tests: 5\nattack_technique: T1235', b'atomic_tests: []\ndisplay_name: x\n', b'attack_technique: T1235\natomic_tests: []\n# \xff',
        b'', b'- a', b'abc', b'attack_technique: T1235\natomic_tests: []\n---\nabc\n', pytest.param(b'[' * 20000, id='nested too deep')
    ])
    async def test_a_file_that_cannot_be_read_costs_only_itself(self, start_with, content):
        abilities, warnings = await start_with('atomics/T1235/T1235.yaml', content)
        assert sorted(abilities) == ['T1234 first', 'T1234 second']
        assert ['T1235.yaml' in warning and '\n' not in warning for warning in warnings] == [True]

    @pytest.mark.parametrize('make', [os.mkdir, lambda file: os.symlink('nowhere', file), lambda file: os.close(os.open(file, os.O_CREAT, 0))],
                             ids=['a folder', 'a link to nothing', 'no right to read'])
    async def test_a_file_that_cannot_be_opened_costs_only_itself(self, server, caplog, make):
        expected = await server()
        shutil.rmtree(os.path.join(hook.data_dir, ABILITIES))
        file = os.path.join(hook.data_dir, 'atomic-red-team', 'atomics', 'T1235', 'T1235.yaml')
        os.remove(file)
        make(file)
        assert await server() == {name: ability for name, ability in expected.items() if name.startswith('T1234')}
        assert [file in record.getMessage() for record in caplog.records if record.levelname == 'WARNING'] == [True]

    async def test_an_empty_part_of_a_file_costs_nothing(self, server, start_with, library):
        expected = await server()
        content = (library / 'atomics' / 'T1235' / 'T1235.yaml').read_bytes()
        assert await start_with('atomics/T1235/T1235.yaml', b'---\n---\n' + content + b'---\n') == (expected, [])

    @pytest.mark.parametrize('broken', [None, 'abc', dict(type='attack-pattern', external_references=None), dict(
        type='attack-pattern', external_references=[dict(source_name='mitre-attack', external_id=['T1235'])],
        kill_chain_phases=[dict(kill_chain_name='mitre-attack', phase_name='discovery')])], ids=['nothing', 'text', 'no references', 'id'])
    async def test_a_broken_technique_costs_no_other_its_tactic(self, server, start_with, library, broken):
        expected = await server()
        assert {ability['tactic'] for ability in expected.values()} == {'discovery'}
        first, second = json.loads((library / self.STIX).read_text(encoding='utf-8'))['objects']
        abilities, warnings = await start_with(self.STIX, json.dumps(dict(objects=[first, broken, second])).encode())
        assert abilities == expected and ['1 entries' in warning and self.STIX in warning for warning in warnings] == [True]

    async def test_a_file_that_cannot_be_written_costs_only_its_test(self, server, steps, caplog):
        """Refuses each payload and each ability once, one after the other."""
        expected, refused = await server(), 0
        while True:
            shutil.rmtree(os.path.join(hook.data_dir, ABILITIES))
            caplog.clear()
            left = [refused]

            def _refuse(event, arguments, left=left):
                if event == 'open' and arguments[2] & (os.O_WRONLY | os.O_RDWR):
                    left[0] -= 1
                    if left[0] == -1:
                        raise PermissionError(errno.EACCES, 'Permission denied')
            steps(_refuse)
            abilities = await server()
            steps(None)
            if left[0] >= 0:
                break
            lost, = expected.keys() - abilities.keys()
            assert abilities == {name: ability for name, ability in expected.items() if name != lost}
            assert [f'"{lost}"' in record.getMessage() for record in caplog.records if record.levelname == 'WARNING'] == [True]
            refused += 1
        assert abilities == expected and refused == 2 * len(expected)

    @pytest.fixture(params=['missing', 'empty folder', 'link', 'volume'])
    def new_server(self, request, server, library, tmp_path, monkeypatch):
        """Each kind of folder that the library can get -> a function that empties the plugin and makes this folder."""
        (library / '.git').mkdir()
        repository, busy = os.path.join(hook.data_dir, 'atomic-red-team'), set()

        def _new_server():
            busy.clear()
            for folder in os.listdir(hook.data_dir):
                folder = os.path.join(hook.data_dir, folder)
                os.unlink(folder) if os.path.islink(folder) else shutil.rmtree(folder)
            shutil.rmtree(tmp_path / 'elsewhere', ignore_errors=True)
            if request.param != 'missing':
                os.mkdir(tmp_path / 'elsewhere' if request.param == 'link' else repository)
            if request.param == 'link':
                os.symlink(tmp_path / 'elsewhere', repository)
            if request.param == 'volume':
                busy.add(repository)

        def _busy(step):
            def _step(*paths, **options):
                if busy & {*paths}:
                    raise OSError(errno.EBUSY, 'Resource busy')
                return step(*paths, **options)
            return _step
        for name in ('rmdir', 'rename', 'replace'):
            monkeypatch.setattr(os, name, _busy(getattr(os, name)))
        yield _new_server
        assert sorted(os.listdir(hook.data_dir)) == [ABILITIES, 'atomic-red-team'] and set(os.listdir(repository)) == set(os.listdir(library))
        assert os.path.islink(repository) == (request.param == 'link')

    @pytest.mark.parametrize('killed', [False, True], ids=['git fails', 'killed'])
    async def test_the_library_comes_whatever_its_folder_is(self, server, new_server, monkeypatch, killed):
        """The first clone brings only a part. The next start brings everything, and the one behind it keeps it."""
        expected, git = await server(), atomic_svc_module.run
        new_server()

        def _failing_git(command, check=False, **_):
            git(command)
            shutil.rmtree(os.path.join(command[-1], 'atomics', 'T1235'))  # git leaves the files that are there if the disk gets full
            if killed:
                raise Killed()
            if check:
                raise subprocess.CalledProcessError(128, command)
            return subprocess.CompletedProcess(command, 128)
        monkeypatch.setattr(atomic_svc_module, 'run', _failing_git)
        try:
            assert await server() == {}
            assert not [file for file in os.listdir(hook.data_dir) if file != 'atomic-red-team'] and not glob.glob(f'{hook.data_dir}/*/.*')  # no half clone
        except Killed:
            pass
        monkeypatch.setattr(atomic_svc_module, 'run', git)
        assert await server() == expected == await server()

    @pytest.mark.parametrize('new_server', ['link', 'volume'], indirect=True)
    async def test_a_part_that_cannot_be_moved_is_moved_at_the_next_start(self, server, new_server, library, steps):
        """Refuses to move each part of the finished clone once, one after the other."""
        expected = await server()
        for refused in range(len(os.listdir(library))):
            new_server()
            left = [refused]

            def _refuse(event, arguments, left=left):
                if event == 'os.rename' and COMPLETE in str(arguments[0]):
                    left[0] -= 1
                    if left[0] == -1:
                        raise PermissionError(errno.EACCES, 'Permission denied')
            steps(_refuse)
            with pytest.raises(PermissionError):
                await server()
            steps(None)
            assert await server() == expected, refused

    async def test_a_clone_is_never_mixed_with_parts_that_somebody_puts_beside_it(self, server, library, tmp_path):
        """Caldera was stopped before it moved the clone up. Then somebody put some parts, in each choice, of another library there."""
        (library / 'README').write_text('of the clone')
        cloned, other, data = await server(), tmp_path / 'other', tmp_path / 'server' / hook.data_dir
        shutil.copytree(library, other)
        (other / 'README').write_text('of somebody')
        shutil.rmtree(other / 'atomics' / 'T1235')
        repository, parts = data / 'atomic-red-team', sorted(os.listdir(library))
        assert len(parts) == 3
        for names in (chosen for number in range(1, len(parts) + 1) for chosen in itertools.combinations(parts, number)):
            for folder in os.listdir(data):
                shutil.rmtree(data / folder)
            shutil.copytree(library, repository / COMPLETE)
            shutil.copytree(other, repository, dirs_exist_ok=True, ignore=lambda folder, _: {*parts} - {*names} if folder == str(other) else ())
            before = self.content_of(data)
            for _ in range(2):
                with pytest.raises(FileExistsError, match=re.escape(', '.join(names))):
                    await server()
                assert self.content_of(data) == before, names
        # The message names two ways out: to keep what is beside the clone, and to empty the folder
        shutil.rmtree(repository / COMPLETE)
        assert (await server()).keys() == {'T1234 first', 'T1234 second'} and self.content_of(repository) == {
            repository / file.relative_to(other): content for file, content in self.content_of(other).items()}
        shutil.rmtree(data / ABILITIES)
        shutil.rmtree(repository)
        repository.mkdir()
        assert await server() == cloned

    async def test_a_part_of_a_clone_never_gets_into_a_library_that_somebody_puts_there(self, server, library):
        expected = await server()
        shutil.rmtree(os.path.join(hook.data_dir, ABILITIES))
        repository = os.path.join(hook.data_dir, 'atomic-red-team')
        os.makedirs(os.path.join(repository, UNFINISHED, 'atomics'))
        with open(os.path.join(repository, UNFINISHED, 'README'), 'w') as file:
            file.write('from the clone')
        assert await server() == expected and set(os.listdir(repository)) - {UNFINISHED} == set(os.listdir(library))

    async def test_whatever_is_broken_costs_only_itself(self, server, start_with, library):
        """Breaks every file of the library, and every value in the files that the import reads, in several ways."""
        def broken(value, whole, write):
            """The whole content for each value in it that is left out or of another kind."""
            for key in list(value) if isinstance(value, dict) else range(len(value)) if isinstance(value, list) else ():
                keep = value[key]
                for wrong in self.WRONG.values():
                    value[key] = wrong
                    yield write(whole).encode()
                value[key] = keep
                yield from broken(keep, whole, write)
                if isinstance(value, dict):
                    del value[key]
                    yield write(whole).encode()
                    value[key] = keep

        def whole_tests(content, technique):
            """The tests of a damaged file of which nothing is damaged."""
            try:
                part = yaml.safe_load(content)
                return part['atomic_tests'] if part['attack_technique'] == technique and 'display_name' in part and isinstance(part['atomic_tests'], list) else []
            except (yaml.YAMLError, UnicodeError, KeyError, TypeError):
                return []

        techniques = json.loads((library / self.STIX).read_text(encoding='utf-8'))['objects']

        def whole_techniques(content):
            """The ids of the techniques in a damaged enterprise-attack.json that are not damaged."""
            try:
                objects = json.loads(content)['objects']
                return [technique['external_references'][0]['external_id'] for technique in techniques if isinstance(objects, list) and technique in objects]
            except (ValueError, KeyError, TypeError):
                return []

        expected, tried = await server(), 0
        assert len(expected) == 4
        for path in sorted(path for path in library.rglob('*') if path.is_file()):
            file, content = str(path.relative_to(library)), path.read_bytes()
            read, write = dict(yaml=(yaml.safe_load, yaml.dump), json=(json.loads, json.dumps)).get(path.suffix[1:], (None, None))
            whole, tests = (read(content), read(content).get('atomic_tests')) if read else (None, None)
            for damaged in [b'', b'\xff', content[:len(content) // 2], content + b'\xff', *broken(whole, whole, write or str)]:
                abilities, warnings = await start_with(file, damaged)
                tried += 1
                if path.suffix == '.yaml':  # a damaged test can be lost or have another content, but not without a word
                    kept = whole_tests(damaged, path.stem)
                    assert {test['name'] for test in tests if test in kept} <= abilities.keys(), (file, damaged)
                    others = {name: ability for name, ability in expected.items() if not name.startswith(path.stem)}
                    assert {name: abilities.get(name) for name in others} == others, (file, damaged)
                    assert len(abilities) == len(expected) or any(path.stem in warning for warning in warnings), (file, damaged)
                else:
                    assert abilities.keys() == expected.keys(), (file, damaged)
                    kept = whole_techniques(damaged) if file == self.STIX else ()
                    assert kept or file != self.STIX or any(file in warning for warning in warnings), damaged
                    assert all(abilities[name] == ability for name, ability in expected.items() if name.partition(' ')[0] in kept), (file, damaged)
        assert tried >= 600

    @pytest.fixture
    def steps(self, monkeypatch):
        """Every step on the disk below plugins/ calls TestOneBrokenPiece.stop first."""
        def _look(event, arguments):
            if TestOneBrokenPiece.stop and event.startswith(('open', 'os.', 'shutil.')) and arguments and str(arguments[0]).startswith('plugins'):
                TestOneBrokenPiece.stop(event, arguments)
        sys.addaudithook(_look)  # stays until the end of the process, but does nothing without stop
        return lambda stop: monkeypatch.setattr(TestOneBrokenPiece, 'stop', stop and staticmethod(stop))

    @pytest.mark.parametrize('new_server, error', [
        *((place, Killed()) for place in ('missing', 'link', 'volume')),
        *(('missing', OSError(number, os.strerror(number))) for number in (errno.ENOSPC, errno.EDQUOT))], indirect=['new_server'])
    async def test_an_import_that_did_not_end_is_done_again(self, server, new_server, library, steps, error):
        """Stops the import before each of its steps on the disk, one after the other. The next start brings everything, and nothing of before."""
        expected, stopped = await server(), 0
        before = os.path.join(hook.data_dir, ABILITIES + UNFINISHED, 'discovery')
        assert len(expected) == 4
        while True:
            new_server()
            os.makedirs(before)
            with open(os.path.join(before, 'old.yml'), 'w') as file:
                file.write(yaml.dump([dict(name='from an older library')]))
            left = [stopped]

            def _stop(event, arguments, left=left):
                if isinstance(error, Killed) or event == 'os.mkdir' or event == 'open' and arguments[2] & (os.O_WRONLY | os.O_RDWR):
                    left[0] -= 1
                    if left[0] < 0:
                        raise error
            steps(_stop)
            try:
                await server()
            except (Killed, OSError):
                pass
            steps(None)
            assert await server() == expected, f'stopped before step {stopped}'
            assert sorted(os.listdir(hook.data_dir)) == [ABILITIES, 'atomic-red-team']
            assert set(os.listdir(os.path.join(hook.data_dir, 'atomic-red-team'))) == set(os.listdir(library))
            if left[0] >= 0:
                break
            stopped += 1
        assert stopped >= 20

    async def test_more_tests_are_added_to_the_abilities_that_are_there(self, server, atomic_svc, library):
        """A finished import stays as it is when somebody imports other files."""
        expected = await server()
        (library / 'more.yaml').write_text(yaml.dump(entry([make_test('more', 'ls')])))
        await atomic_svc.populate_data_directory(str(library / 'more.yaml'))
        assert (await server()).keys() == {*expected, 'more'}

    @pytest.fixture
    def git(self, monkeypatch):
        """The real git, with no settings of this computer -> a function that calls it in a folder."""
        for name in [name for name in os.environ if name.startswith('GIT_')]:
            monkeypatch.delenv(name)
        settings = dict(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1')
        for name, value in dict(settings, **{f'GIT_{who}_{what}': 'x@x.invalid' for who in ('AUTHOR', 'COMMITTER') for what in ('NAME', 'EMAIL')}).items():
            monkeypatch.setenv(name, value)
        return lambda folder, *command: subprocess.run(['git', *command], cwd=folder, check=True, capture_output=True)

    @pytest.fixture
    def git_server(self, git, server, library, monkeypatch):
        """The server with the small library as a repository that the real git clones."""
        self.commit(git, library)

        def _run(command, **options):
            return subprocess.run([str(library) if part.startswith('https:') else part for part in command], **options)
        monkeypatch.setattr(atomic_svc_module, 'run', _run)
        return server

    @staticmethod
    def commit(git, folder):
        git(folder, 'init', '-q')
        git(folder, 'add', '-A')
        git(folder, 'commit', '-q', '-m', 'x')

    @staticmethod
    def content_of(folder, without=()):
        """Every file below a folder, that of git included."""
        return {path: path.read_bytes() for path in folder.rglob('*') if path.is_file() and not any(part in path.parents for part in without)}

    @pytest.mark.parametrize('place', ['plugin', 'plugin as a submodule', 'server'])
    async def test_git_changes_nothing_outside_of_the_library(self, git_server, git, library, tmp_path, place):
        """Starts with every choice of the parts of the library, and with each part of its .git missing, below a checkout that has a newer version."""
        plugin, data = tmp_path / 'server' / 'plugins' / 'atomic', tmp_path / 'server' / hook.data_dir
        expected = await git_server()
        whole = tmp_path / 'whole'
        shutil.move(data / 'atomic-red-team', whole)
        outside = tmp_path / 'server' if place == 'server' else plugin
        (outside / '.gitignore').write_text('data/\npayloads/\n')
        if place == 'plugin as a submodule':
            git(outside, 'init', '-q', '--separate-git-dir', str(tmp_path / 'server' / 'modules'))
        for text in ('old', 'new'):
            (outside / 'README').write_text(text)
            self.commit(git, outside)
        git(outside, 'clone', '-q', '--bare', '.', str(tmp_path / 'origin'))
        git(outside, 'remote', 'add', 'origin', str(tmp_path / 'origin'))
        git(outside, 'reset', '-q', '--hard', 'HEAD~1')
        (outside / 'README').write_text('a change of the user')
        before = self.content_of(tmp_path / 'server', without=(data, plugin / 'payloads'))
        assert len(before) > 10

        parts = sorted(os.listdir(whole))
        missing = [chosen for number in range(len(parts) + 1) for chosen in itertools.combinations(parts, number)]
        missing += [(os.path.join('.git', part),) for part in sorted(os.listdir(whole / '.git'))]
        assert len(parts) == 3 and len(missing) >= 8 + 5
        for names in missing:
            for folder in os.listdir(data):
                shutil.rmtree(data / folder)
            shutil.copytree(whole, data / 'atomic-red-team')
            for name in names:
                path = data / 'atomic-red-team' / name
                shutil.rmtree(path) if path.is_dir() else path.unlink()
            abilities = await git_server()
            assert self.content_of(tmp_path / 'server', without=(data, plugin / 'payloads')) == before, names
            assert abilities == expected or {'atomics', 'atomic_red_team'} & {*names}, names

    @pytest.mark.parametrize('newer', [False, True], ids=['up to date', 'a newer one'])
    async def test_the_library_is_updated_and_no_failure_of_git_stops_the_import(self, git_server, git, library, monkeypatch, newer):
        """The library on the disk has lost a file. Refuses each command of git once, as if it failed and as if there was no git."""
        old, run = await git_server(), atomic_svc_module.run
        new = old.keys()
        if newer:
            (library / 'atomics' / 'T1234' / 'T1234.yaml').write_text(yaml.dump(entry([make_test('new', 'ls')])))
            self.commit(git, library)
            new = {'new', *(name for name in old if name.startswith('T1235'))}
        repository = os.path.join(hook.data_dir, 'atomic-red-team')
        shutil.copytree(repository, 'keep')
        for error in (FileNotFoundError('git'), subprocess.CalledProcessError(128, 'git')):
            for refused in itertools.count():
                shutil.rmtree(hook.data_dir)
                shutil.copytree('keep', repository)
                os.remove(os.path.join(repository, self.STIX))
                left = [refused]

                def _run(command, left=left, error=error, **options):
                    left[0] -= 1
                    if left[0] == -1:
                        raise error
                    return run(command, **options)
                monkeypatch.setattr(atomic_svc_module, 'run', _run)
                abilities = await git_server()
                if left[0] >= 0:
                    break
                assert abilities.keys() in (old.keys(), new), refused
            assert abilities.keys() == new and {ability['tactic'] for ability in abilities.values()} == {'discovery'}
            assert refused >= 4

    @pytest.mark.parametrize('missing', ['nothing', 'the checkout', 'git'])
    async def test_a_library_that_git_cannot_update_is_used_with_a_warning(self, git_server, tmp_path, monkeypatch, caplog, missing):
        expected, repository = await git_server(), os.path.join(hook.data_dir, 'atomic-red-team')
        shutil.rmtree(os.path.join(hook.data_dir, ABILITIES))
        if missing == 'the checkout':
            shutil.rmtree(os.path.join(repository, '.git'))
        if missing == 'git':
            monkeypatch.setenv('PATH', str(tmp_path))
        caplog.clear()
        assert await git_server() == expected
        warnings = [record.getMessage() for record in caplog.records if record.levelname == 'WARNING']
        assert [warning.startswith(f'Not updating {repository}:') for warning in warnings] == [True] * (missing != 'nothing')

    async def test_a_newer_library_does_not_disturb_a_clone_that_is_still_moved(self, git_server, git, library):
        """Caldera was stopped when only one part, each in its turn, was at its place."""
        expected = await git_server()
        shutil.copytree(os.path.join(hook.data_dir, 'atomic-red-team'), 'keep')
        for file in ('README', 'atomics/T1234/more.sh'):
            (library / file).write_text('newer')
        self.commit(git, library)
        repository, parts = os.path.join(hook.data_dir, 'atomic-red-team'), sorted(os.listdir('keep'))
        assert len(parts) == 3
        for part in parts:
            shutil.rmtree(hook.data_dir)
            shutil.copytree('keep', os.path.join(repository, COMPLETE))
            os.rename(os.path.join(repository, COMPLETE, part), os.path.join(repository, part))
            assert await git_server() == expected and sorted(os.listdir(repository)) == parts, part
