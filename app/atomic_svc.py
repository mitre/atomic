import errno
import json
import glob
import hashlib
import os
import re
import shlex
import shutil
import yaml

from collections import defaultdict
from subprocess import DEVNULL, PIPE, CalledProcessError, run

from app.utility.base_world import BaseWorld
from app.utility.base_service import BaseService
from plugins.atomic.app.atomic_inputs import RE_FALSE_LIMIT, RE_VARIABLE, VARIABLE, with_variables
from plugins.atomic.app.atomic_library import ConversionError, LibraryOnTarget

PLATFORMS = dict(windows='windows', macos='darwin', linux='linux')
EXECUTORS = dict(command_prompt='cmd', sh='sh', powershell='psh', bash='sh')
OWN_SHELL = dict(cmd='cmd /c', sh='sh -c', bash='bash -c',  # starts a script in a new shell
                 psh='powershell -ExecutionPolicy Bypass -command')
LINKS = dict(cmd=('cmd', 'psh'), psh=('cmd', 'psh'), sh=('sh', 'bash'))  # executor of a command: shells for its prereqs
CMD_SPECIAL = '&|<>()^'  # characters with a meaning of their own in cmd
RE_PSH_SINGLE_QUOTE = re.compile("(['\u2018\u2019\u201a\u201b])")  # all of them end a text in single quotes
# in PowerShell: a text in quotes (first the one that starts with @ and ends on a line of its own), a comment, a ` with its character
RE_PSH_TEXT = re.compile(r'''@(["'])[^\S\n]*(?=\n).*?\n\1@|"(?:`.|""|[^"`])*"|'(?:''|[^'])*'|<#.*?#>|(?<![^\s;])#(?!{)[^\n]*|`.''', re.DOTALL)
RE_PSH_BRACKET = re.compile(r'`.|\bdo\s*{|[$@]?\(|[{})]', re.IGNORECASE)
PSH_OPERATORS = 'and|or|xor|not|[ci]?(?:eq|ne|[gl][et]|(?:not)?(?:like|match|contains|in)|replace|split|join)'
PSH_OTHER_OPERATORS = 'f|as|is|isnot|band|bor|bxor|bnot|shl|shr'
PSH_KEYWORDS = r'if|else|elseif|do|while|until|for|foreach|switch|try|catch|finally|trap|param|function\s+[\w-]+'  # no statement ends behind them
# The next ones look at a line of PowerShell without its comments and texts, the line break and the line behind it.
# A command that ends with its line. A sign or a word such as -and at its end is only an argument.
RE_PSH_COMMAND_ENDS = re.compile(r'(?:^|[;{|=])\s*(?:return\s+)?(?!(?:%s|return|throw|exit)\b|[\w-]+\s*=(?!=))[a-z_&.?%%]'
                                 r'(?:{[^{}]*}|[^;{}|&()]|&(?!&)|\((?:[^()]|\([^()]*\))*\))*(?<![,&])\n(?![{|])' % PSH_KEYWORDS, re.IGNORECASE)
# A statement that goes on
RE_PSH_GOES_ON = re.compile(r'(?:(?<!`)[({,|]|(?:(?:^|[;{])\s*[\w-]+|[\s\0)\]}]|\$[\w:.]+)[-+*/%%]?=|\s\+|\s-(?:%s))\n|'
                            r'\n(?:[{|]|(?:else|elseif|catch|finally|until|param)\b)' % PSH_OPERATORS, re.IGNORECASE)
# An expression that ends with a . and goes on with a name
RE_PSH_NAME_FOLLOWS = re.compile(r'(?:^|[;{=])\s*(?=[$(\[\0])(?:\${[^{}]*}|[^;{}|=])*(?:(?<=[\0)\]}])|\$[\w:.]+)\.\n')
# A line that may go on or not
RE_PSH_NOT_CLEAR = re.compile(r'(?:(?<!\+)\+|(?<!-)-|[*/%%=.:?&[]|(?:^|[\s;}])(?:%s)|\s-(?:%s)|^\s*\[[\w.]+\(.*\)\])\n'
                              % (PSH_KEYWORDS, PSH_OTHER_OPERATORS), re.IGNORECASE)
RE_PSH_LONE_QUOTE = re.compile('(?<!`)["\'\u2018-\u201e]')
PSH_CODE = r'''"[^"]*"|'[^']*'|[^()"']'''  # inside of $( ), apart from more brackets
RE_PSH_IN_TEXT = re.compile(r'(?P<code>\$\((?:%s|\((?:%s|\((?:%s)*\))*\))*\))|(?P<open>\$\()|(?P<line>`?\n)|(?P<tick>`.)|(?P<quote>["\u201c\u201d\u201e])' % ((PSH_CODE,) * 3))
RE_PRINTS = re.compile(r'\s*(?:(?:echo|write-host|write-output|exit)(?![\w-])[^<>|&(]*)?', re.IGNORECASE)  # a command that only prints a text
# Names a variable in a command and does nothing with it. The quotes are chosen so that every value stays one text, as Caldera escapes it
MENTION = dict(cmd='(set atomic_value=%s) & ', psh='$null = "%s"; ', sh=': %s; ')
PREFIX_HASH_LEN = 6
FOLDER_ID_LEN = 8
NEEDED_IN_FILE = dict(attack_technique=str, atomic_tests=list)  # without these, no test of a file of the library can be imported
ABILITIES = 'abilities'  # the folder in data/ from which Caldera loads them. If it is there, the import is finished
UNFINISHED = '.new'  # ending of a folder that gets its real name only when everything is in it
COMPLETE = '.complete'  # folder in the library with a whole clone, from which the parts are still moved up
NO_ROOM = (errno.ENOSPC, errno.EDQUOT)  # the disk is full: no fault of a test


class ExtractionError(Exception):
    pass


class AtomicService(BaseService):
    """Imports the Atomic Red Team library: gets the repository, turns its tests into abilities of Caldera and copies the files that they need to the payloads."""

    def __init__(self):
        self.log = self.add_service('atomic_svc', self)

        # Atomic Red Team attacks don't come with the corresponding tactic (phase name)
        # so we need to create a match between techniques and tactics.
        # This variable is filled by self._populate_dict_techniques_tactics()
        self.technique_to_tactics = defaultdict(list)

        self.atomic_dir = os.path.join('plugins', 'atomic')
        self.repo_dir = os.path.join(self.atomic_dir, 'data/atomic-red-team')
        self.data_dir = os.path.join(self.atomic_dir, 'data')
        self.payloads_dir = os.path.join(self.atomic_dir, 'payloads')
        self.processing_debug = False

    async def clone_atomic_red_team_repo(self, repo_url=None):
        """
        Ensure the Atomic Red Team repository is present and up to date.

        On every startup this:
          * clones the repo (shallow) if it is missing or empty;
          * otherwise fetches the latest HEAD and fast-forwards to it, if the
            folder is a git checkout of its own.

        Both the atomic tests (atomics/) and the bundled ATT&CK STIX
        (atomic_red_team/enterprise-attack.json) are refreshed together, so the
        STIX is downloaded at startup rather than committed into this plugin.

        Every network operation degrades gracefully: if the host is offline a
        warning is logged and whatever copy is already on disk is used. If
        nothing is on disk and the clone fails, the import is skipped instead of
        crashing the plugin. You can use a specific url via the `repo_url`
        parameter (eg. if you want to use a fork).
        :raises OSError: If the parts of a new clone cannot be moved to their place, or something else is there. The next start tries it again
        """
        if not repo_url:
            repo_url = 'https://github.com/redcanaryco/atomic-red-team.git'

        complete = os.path.join(self.repo_dir, COMPLETE)
        if os.path.isdir(complete):
            self.log.debug('the last start did not move everything of the clone to its place')
        elif not os.path.exists(self.repo_dir) or not set(os.listdir(self.repo_dir)) - {UNFINISHED}:
            self.log.debug('cloning repo %s' % repo_url)
            unfinished, finished = self.repo_dir + UNFINISHED, self.repo_dir
            try:
                os.rmdir(self.repo_dir)
            except FileNotFoundError:
                pass
            except OSError:  # a mounted volume or a link: no other folder can take its place, so its content comes one by one
                unfinished, finished = os.path.join(self.repo_dir, UNFINISHED), complete
            shutil.rmtree(unfinished, ignore_errors=True)
            try:
                run(['git', 'clone', '--depth', '1', repo_url, unfinished],
                    check=True, stdout=DEVNULL, stderr=DEVNULL)
                os.replace(unfinished, finished)
                self.log.debug('clone complete')
            except (CalledProcessError, OSError) as e:
                shutil.rmtree(unfinished, ignore_errors=True)  # it can fill the disk
                self.log.warning('Could not clone Atomic Red Team repo (offline, or no room or no right to write in %s?): %s. '
                                 'Atomic abilities will be unavailable until a startup '
                                 'that can clone it.' % (self.repo_dir, e))
        else:
            # Repo already on disk -> refresh it, but never fail if offline.
            await self._update_atomic_red_team_repo()

        if os.path.isdir(complete):
            parts = os.listdir(complete)
            taken = [name for name in sorted(parts) if os.path.lexists(os.path.join(self.repo_dir, name))]
            if taken:
                raise FileExistsError(f'{self.repo_dir} has a new clone in its folder {COMPLETE}, and {", ".join(taken)} of another library beside it. '
                                      f'Nothing was moved. Delete {COMPLETE} to use what is beside it, or delete everything in the folder, '
                                      'hidden files too, to get a new clone. Then start Caldera again')
            for name in parts:
                os.replace(os.path.join(complete, name), os.path.join(self.repo_dir, name))
            os.rmdir(complete)

    def _is_own_checkout(self):
        """Tell if git works in the library itself. Without a .git there, or with a broken one, it takes a checkout around it: that of the plugin."""
        try:
            return run(['git', 'rev-parse', '--git-dir'], cwd=self.repo_dir, check=True,
                       stdout=PIPE, stderr=DEVNULL, text=True).stdout.strip() == '.git'
        except (CalledProcessError, OSError):
            return False

    async def _update_atomic_red_team_repo(self):
        """
        Fast-forward an existing shallow ART checkout to the latest upstream HEAD
        and heal the bundled enterprise-attack.json if it went missing.

        Updating to the latest commit needs network and is best-effort: failures
        (offline, git absent, corrupt checkout) are logged and swallowed so the
        on-disk copy keeps working. Restoring a deleted tracked file (eg. the
        STIX) is done from the local git object store and works offline.
        """
        if not self._is_own_checkout():
            self.log.warning('Not updating %s: git is missing, or cannot use the folder as a checkout of its own. '
                             'Using the existing on-disk copy.' % self.repo_dir)
            return

        try:
            run(['git', 'fetch', '--depth', '1', 'origin', 'HEAD'],
                cwd=self.repo_dir, check=True, stdout=DEVNULL, stderr=DEVNULL)
            local = run(['git', 'rev-parse', 'HEAD'], cwd=self.repo_dir, check=True,
                        stdout=PIPE, stderr=DEVNULL, text=True).stdout.strip()
            remote = run(['git', 'rev-parse', 'FETCH_HEAD'], cwd=self.repo_dir, check=True,
                         stdout=PIPE, stderr=DEVNULL, text=True).stdout.strip()
            if local == remote:
                self.log.debug('Atomic Red Team repo already up to date')
            else:
                self.log.debug('updating Atomic Red Team repo to latest')
                run(['git', 'reset', '--hard', 'FETCH_HEAD'],
                    cwd=self.repo_dir, check=True, stdout=DEVNULL, stderr=DEVNULL)
                self.log.debug('Atomic Red Team repo updated')
        except (CalledProcessError, OSError) as e:
            self.log.warning('Could not update Atomic Red Team repo (offline?): %s. '
                             'Using the existing on-disk copy.' % e)

        # Heal a missing bundled STIX even when the repo is otherwise up to date
        # (eg. the file was deleted but no new upstream commit exists to reset
        # to). Restoring a tracked file from the local checkout needs no network.
        stix_rel = os.path.join('atomic_red_team', 'enterprise-attack.json')
        if not os.path.isfile(os.path.join(self.repo_dir, stix_rel)):
            self.log.debug('enterprise-attack.json missing; restoring from local checkout')
            try:
                run(['git', 'checkout', '--', stix_rel],
                    cwd=self.repo_dir, check=True, stdout=DEVNULL, stderr=DEVNULL)
            except (CalledProcessError, OSError) as e:
                self.log.warning('Could not restore enterprise-attack.json from local '
                                 'checkout: %s' % e)

    async def populate_data_directory(self, path_yaml=None):
        """
        Populate the 'data' directory with the Atomic Red Team abilities.
        These data will be usable by caldera after importation.
        You can specify where the yaml files to import are located with the `path_yaml` parameter.
        By default, read the yaml files in the atomics/ directory inside the Atomic Red Team repository.
        A file or a test that cannot be read is left out, with a warning.
        :raises OSError: If the disk is full. The import is then not finished, and the next start does it again
        """
        if not self.technique_to_tactics:
            await self._populate_dict_techniques_tactics()

        if not path_yaml:
            path_yaml = os.path.join(self.repo_dir, 'atomics', '**', 'T*.yaml')

        finished = os.path.join(self.data_dir, ABILITIES)
        unfinished = finished + UNFINISHED
        shutil.rmtree(unfinished, ignore_errors=True)  # an import that was broken off
        folder = finished if os.path.exists(finished) else unfinished

        at_total = 0
        at_ingested = 0
        errors = 0
        for filename in glob.iglob(path_yaml):
            try:
                parts = self._read_library_file(filename)
            except Exception as e:
                self.log.warning(f'Leaving out the file {filename}: {self._reason(e)}')
                errors += 1
                continue
            for entries in parts:
                for test in entries['atomic_tests']:
                    at_total += 1
                    try:
                        if await self._save_ability(entries, test, folder):
                            at_ingested += 1
                    except Exception as e:
                        if isinstance(e, OSError) and e.errno in NO_ROOM:
                            raise
                        name = test.get('name') if isinstance(test, dict) else test
                        self.log.warning(f'Leaving out "{name}" of {entries["attack_technique"]}: {self._reason(e)}')
                        errors += 1

        if os.path.exists(unfinished):
            os.replace(unfinished, finished)

        errors_output = f' and ran into {errors} errors' if errors else ''
        self.log.debug(f'Ingested {at_ingested} abilities (out of {at_total}) from Atomic plugin{errors_output}')

    """ PRIVATE """

    @staticmethod
    def _reason(error):
        """Return on one line why something is left out. The text of an error, because its repr can hold the whole file."""
        return str(error) if isinstance(error, ConversionError) else f'it cannot be read ({type(error).__name__}: {" ".join(str(error).split())})'

    @staticmethod
    def _read_library_file(filename):
        """
        Return the content of a file of the library: a list, as a YAML file can have several parts. Empty parts are left out.
        :raises ConversionError: If the file has no tests or does not tell their technique
        """
        parts = [part for part in BaseWorld.strip_yml(filename) if part is not None]
        for key, kind in NEEDED_IN_FILE.items():
            if not parts or not all(isinstance(part, dict) and isinstance(part.get(key), kind) for part in parts):
                raise ConversionError(f'{key} is missing or of a wrong kind')
        return parts

    @staticmethod
    def _gen_single_match_tactic_technique(mitre_json):
        """
        Generator parsing the json from 'enterprise-attack.json',
        and returning couples (phase_name, external_id)
        """
        for obj in mitre_json.get('objects', list()):
            if not obj.get('type') == 'attack-pattern':
                continue
            for e in obj.get('external_references', list()):
                if not e.get('source_name') == 'mitre-attack':
                    continue
                external_id = e.get('external_id')
                for kc in obj.get('kill_chain_phases', list()):
                    if not kc.get('kill_chain_name') == 'mitre-attack':
                        continue
                    phase_name = kc.get('phase_name')
                    yield phase_name, external_id

    async def _populate_dict_techniques_tactics(self):
        """
        Populate internal dictionary used to match techniques to corresponding tactics.
        Use the file 'enterprise-attack.json' located in the Atomic Red Team repository.

        If the STIX file is missing (eg. the repo could not be cloned because the
        host is offline) or cannot be read, abilities without a mapping fall back to
        the 'redcanary-unknown' tactic rather than failing the import. An entry of
        the file that cannot be read is left out, with one warning for all of them.
        """
        enterprise_attack_path = os.path.join(self.repo_dir, 'atomic_red_team', 'enterprise-attack.json')

        if not os.path.isfile(enterprise_attack_path):
            self.log.warning('ATT&CK STIX (%s) not found; importing abilities without tactic '
                             'mapping (offline?).' % enterprise_attack_path)
            return

        broken = []
        try:
            with open(enterprise_attack_path, 'r', encoding='utf-8') as f:
                mitre_json = json.load(f)

            for entry in mitre_json['objects']:
                try:
                    for phase_name, external_id in self._gen_single_match_tactic_technique(dict(objects=[entry])):
                        if isinstance(phase_name, str):  # it becomes the name of a folder
                            self.technique_to_tactics[external_id].append(phase_name)
                except Exception as e:
                    broken.append(self._reason(e))
        except Exception as e:
            self.log.warning(f'ATT&CK STIX ({enterprise_attack_path}) not used: {self._reason(e)}. Importing abilities without tactic mapping.')
        if broken:
            self.log.warning(f'Leaving out {len(broken)} entries of the ATT&CK STIX ({enterprise_attack_path}). The first one: {broken[0]}')

    def _handle_attachment(self, attachment_path):
        """Copy a file of the library into the payloads folder of the plugin. A part of its checksum in the name keeps files with the same name apart.

        :param attachment_path: path of the file, with / between its parts
        :return: name of the payload
        """
        # attachment_path must be a POSIX path
        payload_name = os.path.basename(attachment_path)
        # to avoid collisions between payloads with the same name
        with open(attachment_path, 'rb') as f:
            h = hashlib.md5(f.read(), usedforsecurity=False).hexdigest()
        payload_name = h[:PREFIX_HASH_LEN] + '_' + payload_name
        shutil.copyfile(attachment_path, os.path.join(self.payloads_dir, payload_name))
        return payload_name

    def _library_for(self, test, platform):
        """Return the library as an ability finds it on its target. Each ability has a folder of its own there."""
        name = (test.get('ability_id') or self._ability_id(test))[:FOLDER_ID_LEN]
        return LibraryOnTarget(os.path.join(self.repo_dir, 'atomics'), platform, name, lambda problem: self.log.warning(f'"{test["name"]}": {problem}'))

    @staticmethod
    def _ability_id(test):
        """Return the ID of the ability for a test: a checksum of its whole content, so it stays the same until the test changes."""
        return hashlib.md5(json.dumps(test).encode(), usedforsecurity=False).hexdigest()

    @staticmethod
    def _use_default_inputs(test, string_to_analyse):
        """
        Look if variables are used in `string_to_analyse`, and if any variable was given
        a default value, use it. Any other variable stays as it is, for Caldera to fill in.
        """
        defaults = test.get('input_arguments') or dict()
        for _ in defaults:  # a default can name another input, so look again, at most once for each input
            for full_var_str, varname in dict.fromkeys(RE_VARIABLE.findall(string_to_analyse)):
                default_var = (defaults.get(varname) or dict()).get('default')
                if default_var is not None:
                    string_to_analyse = string_to_analyse.replace(full_var_str, str(default_var))
        return string_to_analyse

    @staticmethod
    def _handle_multiline_commands(cmd, executor):
        """
        Return the lines of a command joined into one.
        :raises ExtractionError: If it is not clear where each statement or text of PowerShell ends
        """
        texts = []

        def _put_aside(match):
            """The lines of a text in quotes are no commands. A comment block, or a ` at the end of a line, is only a space."""
            if match[0] == '`\n' or match[0].startswith('<#'):
                return ' '
            if match[0][0] in '`#':
                return match[0]
            texts.append(AtomicService._powershell_text_on_one_line(match[0]) if '\n' in match[0] else match[0])
            return f'\0{len(texts) - 1}\0'

        on_several_lines = '\n' in cmd.strip()
        if executor == 'psh':
            cmd = RE_PSH_TEXT.sub(_put_aside, cmd)
        command_lines = cmd.strip().split("\n")
        if executor == 'cmd':
            return ' && '.join(AtomicService._remove_dos_comment_lines(command_lines))
        else:
            command_lines = AtomicService._remove_shell_comments(command_lines, executor)
            if executor == 'psh' and on_several_lines and any(map(RE_PSH_LONE_QUOTE.search, command_lines)):
                raise ExtractionError
            joined = AtomicService._concatenate_shell_commands(command_lines, executor)
            return re.sub('\0([0-9]+)\0', lambda match: texts[int(match[1])], joined)

    @staticmethod
    def _concatenate_shell_commands(command_lines, executor='sh'):
        """Concatenate multiple shell command lines. The ; character won't be added at the end of each command if the
        command line ends in "then" or "do", is an "else" or already ends with a ; character, or if a PowerShell statement
        goes on in the next line.
        Whitespace-only lines are skipped to avoid producing stray ';' separators."""
        to_concat = []
        non_empty_lines = [cmd for cmd in command_lines if cmd.strip()]
        num_lines = len(non_empty_lines)
        separators = AtomicService._powershell_separators(non_empty_lines) if executor == 'psh' else ['; '] * num_lines
        for index, cmd in enumerate(non_empty_lines):
            to_concat.append(cmd)
            if re.search(r'do\s*$', cmd) or re.search(r'then\s*$', cmd) or re.search(r'(^|;)\s*else\s*$', cmd) or re.search(r';\s*$', cmd):
                if not re.search(r'\s+$', cmd):
                    to_concat.append(' ')
            elif index < num_lines - 1:
                to_concat.append(separators[index])
        return ''.join(to_concat)

    @staticmethod
    def _powershell_text_on_one_line(text):
        """
        Return a text of PowerShell with `n for each line break, because an agent gets a command without its line breaks.
        :param text: Text on several lines, with its quotes: "", '', @""@ or @''@
        :raises ExtractionError: If a $( in the text has no end
        """
        in_lines = text[0] == '@'  # then a quote inside of the text is an ordinary character
        content = text[text.index('\n') + 1:-3] if in_lines else text[1:-1]
        if text.lstrip('@').startswith("'"):
            content = re.sub('([`$"\u201c\u201d\u201e])', r'`\1', content if in_lines else content.replace("''", "'"))
            return '"%s"' % content.replace('\n', '`n')

        def _keep_meaning(match):
            """Return what takes the place of one special part of the text.

            :param match: match of RE_PSH_IN_TEXT: a line break, a $( ) with code, or a quote; any other match stays as it is
            :raises ExtractionError: If a $( has no end
            """
            if match['open']:
                raise ExtractionError
            if match['line']:
                return '`n'
            if match['code']:
                return '$(%s)' % AtomicService._handle_multiline_commands(match['code'][2:-1], 'psh')
            return '`' + match['quote'] if match['quote'] and in_lines else match[0]

        return '"%s"' % RE_PSH_IN_TEXT.sub(_keep_meaning, content)

    @staticmethod
    def _powershell_separators(lines):
        """
        Return what stands behind each line of PowerShell when it is joined with the next one: a ; if a statement ends there,
        a space if it goes on, and nothing behind a . that asks for a name.
        :param lines: Lines of the command, without comments and without texts in quotes
        :raises ExtractionError: If a line does not show whether its statement goes on
        """
        separators, opened, closed, start = [], [], '', ''
        for line, following in zip(lines, lines[1:]):
            for bracket in RE_PSH_BRACKET.findall(start + line):
                if bracket in ')}':
                    closed = opened.pop() if opened else ''
                elif bracket[0] != '`':
                    opened.append(bracket.lower())
            start = 'do ' if re.search(r'\bdo\s*$', line, re.IGNORECASE) else ''
            pair = f'{line.rstrip()}\n{following.lstrip()}'
            if separators[-1:] == ['']:
                pair = f'$_.{pair}'  # the line starts with the name that the . before it asks for
            ends_loop = closed.startswith('do') and re.search(r'}\nwhile\b', pair, re.IGNORECASE)
            if opened[-1:] == ['('] or ends_loop:
                separators.append(' ')
            elif RE_PSH_COMMAND_ENDS.search(pair):
                separators.append(' ; ' if line.rstrip().endswith('.') else '; ')  # PowerShell reads ".; as a . without its name
            elif RE_PSH_GOES_ON.search(pair):
                separators.append(' ')
            elif RE_PSH_NAME_FOLLOWS.search(pair):
                separators.append('')
            elif RE_PSH_NOT_CLEAR.search(pair):
                raise ExtractionError
            else:
                separators.append('; ')
        return separators

    @staticmethod
    def _remove_dos_comment_lines(command_lines):
        """Remove lines that start with REM or :: comments for Windows DOS cmd. Does not handle trailing comments."""
        def _starts_with_comment(line):
            return re.match(r'^\s*@?\s*rem\s+', line, re.IGNORECASE) or re.match(r'^\s*::\s+', line, re.IGNORECASE)

        return [line for line in command_lines if not _starts_with_comment(line)]

    @staticmethod
    def _remove_shell_comments(command_lines, executor):
        """Remove lines that start with a # comment. Also remove trailing comments. The # of a variable starts no comment."""
        comment = r'#(?!{)'

        def _starts_with_comment(line):
            """Tell if the whole line is a comment. The result is a match or None."""
            return re.match(r'^\s*' + comment, line)

        def _remove_escaped_quotes(line):
            regex = r'`("|\')' if executor == 'psh' else r'\\(\'|")'
            return re.sub(regex, '', line)

        def _index_within_completed_quotes_and_contents(line, index):
            start_index = 0
            while start_index < len(line) and start_index <= index:
                to_process = line[start_index:]
                quote_match = re.search(r'\'|"', to_process)
                if not quote_match:
                    return False
                start_quote_index = quote_match.start()
                first_quote_char = to_process[start_quote_index]
                quote_matches = list(re.finditer(first_quote_char, to_process))
                if len(quote_matches) > 1:
                    closing_quote_index = quote_matches[1].start()
                    if start_quote_index + start_index <= index <= closing_quote_index + start_index:
                        return True
                    else:
                        start_index = closing_quote_index + start_index + 1
                else:
                    # Unbalanced quotes. Since line only goes up to the start of the comment,
                    # the comment must be inside quotes.
                    return True
            return False

        def _remove_trailing_comment(line):
            """Return the line without the comment at its end. A # inside of quotes starts no comment."""
            trailing_comment_regex = r'(;|\s)\s*' + comment
            for match in re.finditer(trailing_comment_regex, line):
                # Check if the trailing comment is actually part of a closed quote group
                removed_escaped_quotes = _remove_escaped_quotes(line[0:match.end()])
                if not _index_within_completed_quotes_and_contents(removed_escaped_quotes, match.start()):
                    return line[0:match.start()]
            return line

        ret_lines = []
        for command_line in command_lines:
            if not _starts_with_comment(command_line):
                processed = _remove_trailing_comment(command_line)
                if processed:
                    ret_lines.append(processed)
        return ret_lines

    async def _prepare_cmd(self, test, platform, executor, cmd):
        """
        Handle a command or a cleanup (both are formatted the same way), given in `cmd`.
        Return the cmd formatted as needed and the paths of the library that it names.
        """
        cmd, paths = self._library_for(test, platform).place_paths(self._use_default_inputs(test, cmd))
        try:
            cmd = self._handle_multiline_commands(cmd, executor)
        except ExtractionError:
            self.log.warning(f'Unable to tell where each PowerShell statement of "{test["name"]}" ends. Defaulting to a ; behind '
                             f'each line - this may cause the produced ability to behave unexpectedly.')
            cmd = self._concatenate_shell_commands(self._remove_shell_comments(cmd.strip().split('\n'), executor))
        return cmd, paths

    async def _prepare_executor(self, test, platform, executor):
        """
        Prepare the command and cleanup, and return them with the needed payloads.
        """
        command, paths = await self._prepare_cmd(test, platform, executor, test['executor']['command'])
        prereq_name = test.get('dependency_executor_name') or test['executor']['name']
        prereq_type = EXECUTORS.get(prereq_name, 'unknown')
        prereq_shell = prereq_name if prereq_name in OWN_SHELL else prereq_type  # sh and bash are two shells
        for dependence in reversed(test.get('dependencies') or []):  # each goes in front, so the first one runs first
            prereq_test, paths_test = await self._prepare_cmd(test, platform, prereq_type,
                                                              dependence.get('prereq_command') or '')
            prereq, paths_prereq = await self._prepare_cmd(test, platform, prereq_type,
                                                           dependence.get('get_prereq_command') or '')
            try:
                with_prereq = await self._prereq_formater(prereq_test, prereq, prereq_shell, executor, command)
                if with_prereq != command:
                    paths.extend(paths_test + paths_prereq)
                command = with_prereq
            except ExtractionError:
                self.log.debug(f'Skipping pre-req for "{test["name"]}"')
        cleanup, paths_cleanup = await self._prepare_cmd(test, platform, executor,
                                                         test['executor'].get('cleanup_command') or '')
        paths.extend(paths_cleanup)

        library = self._library_for(test, platform)
        payloads = {file: self._handle_attachment(os.path.join(library.atomics_dir, file)) for file in library.files_of(paths)}
        command = library.set_up(paths, payloads, executor) + command
        cleanup = library.take_away(paths, cleanup, executor)
        for variable, name in dict.fromkeys(RE_VARIABLE.findall(cleanup)):  # Caldera gives a cleanup only the values that its command had
            if name.startswith(VARIABLE.partition('%')[0]) and variable not in command:
                command = MENTION.get(executor, MENTION['sh']) % variable + command
        if RE_FALSE_LIMIT.search(command) or RE_FALSE_LIMIT.search(cleanup):
            raise ConversionError('Caldera cannot fill in a variable in front of the signs ]}')

        return command, cleanup, list(dict.fromkeys(payloads.values()))

    async def _save_ability(self, entries, test, folder=None):
        """
        Return True if an ability was saved.
        :param folder: Where to save it, by default the folder from which Caldera loads the abilities
        """
        ability_id = self._ability_id(test)
        test, variables = with_variables(entries, test)
        test['ability_id'] = ability_id

        tactics_li = self.technique_to_tactics.get(entries['attack_technique'], ['redcanary-unknown'])
        tactic = 'multiple' if len(tactics_li) > 1 else tactics_li[0]

        data = dict(
            id=ability_id,
            name=test['name'],
            description=test['description'],
            tactic=tactic,
            technique=dict(
                attack_id=entries['attack_technique'],
                name=entries['display_name']
            ),
            platforms=dict()
        )
        for p in test['supported_platforms']:
            if test['executor']['name'] != 'manual':
                # manual tests are expected to be run manually by a human, no automation is provided
                executor = EXECUTORS.get(test['executor']['name'], 'unknown')
                platform = PLATFORMS.get(p, 'unknown')

                command, cleanup, payloads = await self._prepare_executor(test, platform, executor)
                data['platforms'][platform] = dict()
                data['platforms'][platform][executor] = dict(command=command, payloads=payloads, cleanup=cleanup)
                if executor == 'psh':
                    data['platforms'][platform][executor]['parsers'] = {'plugins.atomic.app.parsers.atomic_powershell':
                                                                        [{'source': 'validate_me'}]}

        used = json.dumps(data['platforms'], ensure_ascii=False)
        needed = [f'- {name}: {text}' for name, text in variables.items() if '#{%s}' % name in used]
        if needed:
            data['description'] = '\n'.join([(test['description'] or '').rstrip(), '', 'Needs a value for:', *needed]).lstrip()

        if data['platforms']:  # this might be empty, if so there's nothing useful to save
            d = os.path.join(folder or os.path.join(self.data_dir, ABILITIES), tactic)
            if not os.path.exists(d):
                os.makedirs(d)
            file_path = os.path.join(d, '%s.yml' % ability_id)
            with open(file_path, 'w') as f:
                f.write(yaml.dump([data], explicit_start=True, sort_keys=False))
            return True

        return False

    async def _prereq_formater(self, prereq_test, prereq, prereq_type, exec_type, ability_command):
        """
        Put a prereq in front of a command. The prereq is installed only if its test fails. The test and the installation
        each run in a shell of their own, as in Atomic Red Team: an exit there does not end the command.
        A failed installation is handled as a failed line of a command: cmd stops there, sh and psh go on.
        :param prereq_test: Test to see if the prereq is there (exit code 0), as one line
        :param prereq: Command to install prereq if required, as one line
        :param prereq_type: Which shell this prereq should target (psh, sh, bash, cmd)
        :param exec_type: Which executor this ability should target (psh, sh, cmd)
        :param ability_command: Existing commands for this ability
        :return: Full formed, staged command
        """
        prereq = prereq.rstrip()
        if 'exit' not in prereq_test.lower() or self._only_prints(prereq, prereq_type):
            if self.processing_debug:
                self.log.debug(f'Action ({prereq}) cannot be automated automatically.')
                if prereq.startswith('echo'):
                    self.log.debug(f'Try to satisfy: {prereq.split("echo")[1].split("; exit")[0]}')
                elif prereq.startswith('Write-Host'):
                    self.log.debug(f'Try to satisfy: {prereq.split("Write-Host ")[1]}')
            raise ExtractionError
        if prereq_type not in LINKS.get(exec_type, ()):
            self.log.warning(f'Unable to deduce a way to link a {prereq_type} prereq and a {exec_type} ability. '
                             f'Defaulting to just the ability - this may cause the produced ability to behave '
                             f'unexpectedly.')
            return ability_command
        prereq_test = self._in_own_shell(prereq_test, prereq_type, exec_type)
        prereq = self._in_own_shell(prereq, prereq_type, exec_type)
        if exec_type == 'cmd':
            return f'({prereq_test} || {prereq}) && {ability_command}'
        if exec_type == 'psh':
            return f'{prereq_test}; if ($LASTEXITCODE -ne 0) {{ {prereq} }}; {ability_command}'
        return f'{prereq_test} || {prereq}; {ability_command}'

    @staticmethod
    def _only_prints(script, script_type):
        """
        Tell if a script does nothing, or nothing but print a text for a person.
        :param script: What the shell has to run, as one line
        :param script_type: Which shell the script targets (psh, sh, bash, cmd)
        """
        quotes = '"[^"]*"' if script_type == 'cmd' else '"[^"]*"|\'[^\']*\''
        alone = '""' if script_type == 'psh' else ''  # PowerShell prints a text that stands alone, the others run it
        return all(command.strip() == alone or RE_PRINTS.fullmatch(command) for command in re.split('&&|;', re.sub(quotes, '""', script)))

    @staticmethod
    def _in_own_shell(script, script_type, caller_type):
        """
        Return the command that runs a script in a shell of its own.
        :param script: What the shell has to run, as one line
        :param script_type: Which shell the script targets (psh, sh, bash, cmd)
        :param caller_type: Which executor runs the returned command (psh, sh, cmd)
        """
        if caller_type == 'sh':
            return f'{OWN_SHELL[script_type]} {shlex.quote(script)}'
        if script_type == 'psh':
            # powershell.exe reads \" as a quote, and in front of a quote \\ as a backslash
            script = re.sub(r'(\\*)"', r'\1\1\\"', script)
            if script.endswith('\\'):
                script += ' '
        elif caller_type == 'psh' and script.endswith('"'):
            script += ' '  # PowerShell puts quotes around a text with a space outside of quotes, and cmd takes the outer quotes away
        if caller_type == 'psh':
            script = RE_PSH_SINGLE_QUOTE.sub(r'\1\1', script)
            return f"{OWN_SHELL[script_type]} '{script}'"
        # For cmd every quote starts or ends a quoted part, \" too. Outside of those parts its own characters need a ^.
        line, quoted = '', True
        for char in script:
            if char == '"':
                quoted = not quoted
            elif char in CMD_SPECIAL and not quoted:
                line += '^'
            line += char
        end = '"' if quoted else '^"'
        return f'{OWN_SHELL[script_type]} "{line}{end}'
