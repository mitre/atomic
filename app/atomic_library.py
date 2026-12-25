"""Gives the files and folders of the Atomic Red Team library a real place on the target."""
import os
import re
import shlex

# The folder of an agent on its target. No variable of a shell stands in it, because some texts in quotes would keep that as it is.
# Caldera fills in the paw, so that two agents on one computer do not touch the files of each other.
AGENT_FOLDER = {'windows': 'C:\\caldera-#{paw}', None: '/tmp/caldera-#{paw}'}  # nosec B108: it is not on this server. None stands for every other platform
EXTERNAL = 'ExternalPayloads'  # what prerequisites download is kept here, for all abilities of the agent
MAX_FILES = 50  # that a path can bring; in 2026 the biggest folder that a test names has 7
# Where Atomic Red Team puts its library if nobody chooses another folder: some tests name this folder itself
INSTALLED = r'''(?:(?<![a-z\d])[a-z]:|(?<=[\\/][a-z]\$)(?P<share>)|(?<![\w.:/\\}-])(?:~|/tmp|/root|/(?:home|Users)/[\w.-]+|%(?:UserProfile|SystemDrive)%|
                \$\{?(?:env:)?(?:HOME|UserProfile|SystemDrive)\}?))[\\/]+AtomicRedTeam[\\/]+(?:atomics|(?P<installed_external>EXTERNAL))(?![\w.-])'''
RE_LIBRARY = re.compile(r'''(?:\$\{(?:env:)?NAME(?:[^\w{}](?:[^{}]|\$\{[^{}]*\})*)?\}|\$\(\s*(?:\$(?:env:)?)?NAME\s*\)|%NAME(?::[^%\n]*)?%|!NAME!|\$(?:env:)?NAME|NAME|INSTALLED)
                            (?:(?P<quote>["']?)[\\/]+\.\.[\\/]+(?:atomics|(?P<external>EXTERNAL))(?![\w.-]))?'''
                        .replace('INSTALLED', INSTALLED).replace('NAME', 'PathToAtomicsFolder').replace('EXTERNAL', EXTERNAL), re.IGNORECASE | re.VERBOSE)
RE_PATH = re.compile(r'''((?:[\\/]+[^\\/\n"'`<>|;&*?]+)*)([\\/]*[^\\/\s"'`<>|;&]*[*?])?''')
RE_PATH_ENDS = re.compile(r'[\s,:(){}$%]+')  # signs that seldom stand in a name
RE_PATTERN = re.compile(r'[\w.#-]*[\[{$%]')  # a name that only the shell knows: [ab].sh, {a,b}.sh, $name
RE_QUOTE_IN_PATH = re.compile(r'''(?<![\s"'=])["'](?=[\\/][\w.*])|(?<=[\\/])["'](?=[\w*])''')  # "$folder"/file, "$folder/"*
RE_TECHNIQUE = r'T\d{4}(?:\.\d{3})?'
RE_BESIDE = re.compile(r'(?<![\w\\/])(?:\.?[\\/])?(?=%s[\\/])' % RE_TECHNIQUE)  # a path that starts in the folder of the library
RE_NAMED = re.compile(r'''(?<![\w.-])(?<!%s[\\/])(?=%s["']?[\\/])''' % (EXTERNAL, RE_TECHNIQUE), re.IGNORECASE)  # such a path in any place
RE_WEB_ADDRESS = re.compile(r'''\b(?:https?|ftp)://[^\s"'<>]+''', re.IGNORECASE)
# $PathToAtomicsFolder + "...", and $x = $PathToAtomicsFolder: in an expression PowerShell takes a text only in quotes
RE_PSH_ADDED, RE_PSH_SET, RE_PSH_ENDS = re.compile(r'''\s*\+\s*["'$]'''), re.compile(r'\$\w+\s*=\s*$'), re.compile(r'\s*(?:[;)]|$)', re.MULTILINE)
RE_CMD_TAKES_REST = re.compile(r'(?:^|[&|(])\s*@?(?:if|for)\b', re.IGNORECASE)  # whatever stands behind it on its line belongs to it


class LibraryError(Exception):
    pass


class LibraryOnTarget:
    """The library as one ability finds it on its target: only with the files that the ability names."""

    def __init__(self, atomics_dir, platform, name, warn):
        """
        :param atomics_dir: The atomics/ folder of the library on this server
        :param platform: Platform of the target
        :param name: Name of the folder of the ability on the target
        :param warn: Called with a text for each file that a test names and that cannot be sent
        """
        self.warn = warn
        self.atomics_dir = atomics_dir
        self.is_windows = platform == 'windows'
        self.sign = '\\' if self.is_windows else '/'
        agent_folder = AGENT_FOLDER.get(platform, AGENT_FOLDER[None])
        self.folder = f'{agent_folder}{self.sign}{name}'
        self.external = f'{agent_folder}{self.sign}{EXTERNAL}'

    def place_paths(self, text):
        """
        Replace the folder of the library in a text with the one on the target.

        :return: The text, and the paths of the library that it names, see _find()
        """
        paths = []

        def _place(match):
            external, rest = match['external'] or match['installed_external'], text[match.end():]
            folder = self.external if external else self.folder
            if external:
                paths.append((EXTERNAL, False))
            else:
                if not re.match(r'''["']?[\\/]''', rest):
                    paths.extend(path for beside in RE_BESIDE.finditer(text) for path in self._find('/' + text[beside.end():]))
                paths.extend(self._find(rest))
            if match['share'] is not None:
                folder = folder.split(':')[-1]
            elif match[0][0] == '$' and (RE_PSH_ADDED.match(rest) or RE_PSH_SET.search(text[:match.start()]) and RE_PSH_ENDS.match(rest)):
                folder = self._quoted_for_psh(folder)
            return folder + (match['quote'] or '')

        placed = RE_LIBRARY.sub(_place, text)
        for file in self._files_named_in(text):
            if not any(there and f'{file}/'.startswith(f'{path}/') for path, there in paths):
                self.warn(f'the file {file} of the library is not sent, because it is not clear how the test names it')
        return placed, list(dict.fromkeys(paths))

    def files_of(self, paths):
        """
        Return the files that the target needs, as paths in the library.

        :raises LibraryError: If a folder has too many files to send them
        """
        files = []
        for path, _ in filter(all, paths):  # not the library as a whole, and nothing that is not in it
            here = os.path.join(self.atomics_dir, path)
            found = [here] if os.path.isfile(here) else [os.path.join(folder, name) for folder, _, names in os.walk(here) for name in sorted(names)]
            if len(found) > MAX_FILES:
                raise LibraryError(f'the folder {path} of the library has {len(found)} files, and at most {MAX_FILES} can be sent')
            files += [os.path.relpath(file, self.atomics_dir).replace(os.sep, '/') for file in filter(self._can_send, found)]
        return list(dict.fromkeys(files))

    def set_up(self, paths, payloads, executor):
        """
        Return the start of a command that puts each payload where the command looks for it. The agent has the payloads
        side by side in the folder where the command starts, and removes them behind it.

        :param paths: Paths of the library that the command, its prerequisites and its cleanup name
        :param payloads: Name of the payload for each file of files_of()
        :param executor: Which executor runs the command (cmd, psh, sh)
        """
        if not paths:
            return ''
        folders = {os.path.dirname(file) for file in payloads} | {path for path, _ in paths if path not in payloads}
        folders = {self.external if folder == EXTERNAL else self._on_target(folder) for folder in folders}
        folders = sorted(folder for folder in folders if not any(other.startswith(folder + self.sign) for other in folders))
        files = [(payload, self._on_target(file)) for file, payload in payloads.items()]
        if executor == 'cmd':
            return ' & '.join([f'(if not exist "{folder}" mkdir "{folder}")' for folder in folders]
                              + [f'copy /y "{payload}" "{file}" >nul' for payload, file in files] + [''])
        if executor == 'psh':
            return '; '.join([f'New-Item -ItemType Directory -Force {",".join(map(self._quoted_for_psh, folders))} | Out-Null']
                             + [f'Copy-Item -Force -LiteralPath {self._quoted_for_psh(payload)} -Destination {self._quoted_for_psh(file)}' for payload, file in files] + [''])
        programs = [self._on_target(file) for file in payloads if os.access(os.path.join(self.atomics_dir, file), os.X_OK)]
        return '; '.join([f'mkdir -p {shlex.join(folders)}'] + [f'cp {shlex.join(pair)}' for pair in files]
                         + ([f'chmod +x {shlex.join(programs)}'] if programs else []) + [''])

    def take_away(self, paths, cleanup, executor):
        """Return the cleanup with a last step that removes the folder of the ability. The external payloads stay for the next ability."""
        if all(path == EXTERNAL for path, _ in paths):
            return cleanup
        # Windows does not remove the folder in which the shell is
        root = f'{"C:" if self.is_windows else ""}{self.sign}'
        remove = dict(cmd=f'cd /d {root} & rmdir /s /q "{self.folder}"',
                      psh=f'Set-Location {root}; Remove-Item -Recurse -Force -LiteralPath {self._quoted_for_psh(self.folder)} -ErrorAction Ignore'
                      ).get(executor, f'rm -rf {shlex.quote(self.folder)}')
        if not cleanup.strip():
            return remove
        cleanup = cleanup.rstrip()
        if executor == 'cmd' and RE_CMD_TAKES_REST.search(cleanup) or executor == 'sh' and re.search(r'\bexit\b', cleanup):
            cleanup = f'( {cleanup} )'  # then an exit ends only the part in brackets
        between = ' ' if re.search(r'(?<!\\)[;&]$', cleanup) else ' & ' if executor == 'cmd' else '; '
        return f'{cleanup}{between}{remove}'

    def _on_target(self, path):
        return self.sign.join([self.folder, *filter(None, path.split('/'))])

    @staticmethod
    def _quoted_for_psh(text):
        return "'%s'" % text.replace("'", "''")

    def _files_named_in(self, text):
        """Return the files of the library that a text names in any way, but not as a part of a web address."""
        text = RE_WEB_ADDRESS.sub('', text)
        named = [self._find('/' + text[start.end():])[-1][0] for start in RE_NAMED.finditer(text)]
        return [path for path in dict.fromkeys(named) if os.path.isfile(os.path.join(self.atomics_dir, path))]

    def _find(self, text):
        """
        Find the path of the library with which a text starts.

        :return: Pairs. The last one is the path, and True. If the library has no such path, because the test makes or downloads it, it is
            the folder in which it will be, and False. The others are folders that only have to be there, because the path leaves them with ..
        """
        text = RE_QUOTE_IN_PATH.sub('', text.partition('\n')[0])
        if not self.is_windows:
            text = re.sub(r'\\(?=[ ()\[\]])', '', text)
        path, wildcard = RE_PATH.match(text).groups()
        parts = [part for part in re.split(r'[\\/]+', path) if part and part != '.']
        found, passed = '', []
        for index, part in enumerate(parts):
            if part == '..':
                if not found:
                    outside = RE_PATH_ENDS.split('/'.join(parts[index + 1:]).partition('/')[0])[0]
                    return [*passed, (EXTERNAL if outside.lower() == EXTERNAL.lower() else '', False)]
                passed.append((found, False))
                found = os.path.dirname(found)
                continue
            name, whole = self._name_in(found, part), part
            while not name and RE_PATH_ENDS.search(part):  # a name can have a space, but more often the path ends there
                part = part[:list(RE_PATH_ENDS.finditer(part))[-1].start()]
                name = self._name_in(found, part)
            if not name and parts[index + 1:index + 2] == ['..'] and re.fullmatch(r'[\w. -]+', whole):
                name = whole  # the test makes this folder and leaves it at once
            if not name:
                ends_before = RE_PATH_ENDS.match(whole) or RE_PATTERN.match(whole) or wildcard and index == len(parts) - 1
                return [*passed, (found, True) if ends_before else ('/'.join(filter(None, [found, *self._made_later(parts[index:])[:-1]])), False)]
            found = f'{found}/{name}'.lstrip('/')
            if name != whole and part != whole or os.path.isfile(os.path.join(self.atomics_dir, found)):
                break
        return [*passed, (found, True)]

    @staticmethod
    def _made_later(parts):
        """Return the names in the part of a path that is not in the library, up to one that is no plain name."""
        names = []
        for part in parts:
            name = RE_PATH_ENDS.split(part)[0]
            if not re.search(r'\w', name):
                break
            names.append(name)
            if name != part:
                break
        return names

    def _name_in(self, folder, name):
        """Return the name as the library writes it, or None. For Windows a name in other capitals is the same."""
        here = os.path.join(self.atomics_dir, folder)
        names = os.listdir(here) if name and os.path.isdir(here) else []
        if name not in names:
            name = next((other for other in sorted(names) if self.is_windows and other.lower() == name.lower()), None)
        return name if name and self._can_send(os.path.join(here, name)) else None

    def _can_send(self, path):
        """Tell if a file or folder can be read and is in the library. A link can lead to any file of this server, or to nothing."""
        real = os.path.realpath(path)
        can_send = real.startswith(os.path.realpath(self.atomics_dir) + os.sep) and os.access(real, os.R_OK)
        if not can_send:
            self.warn(f'{os.path.relpath(path, self.atomics_dir)} of the library is not sent, because it cannot be read or is a link that leaves the library')
        return can_send
