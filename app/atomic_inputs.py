"""Makes a variable of Caldera out of each value of an Atomic test that is only an example."""
import re

RE_VARIABLE = re.compile('(#{(.*?)})', re.DOTALL)
VARIABLE = 'atomic.%s.%s'  # technique and input. No variable of Caldera itself starts like this

# A value that nobody can use as it is
RE_EXAMPLE = re.compile('|'.join((
    r'(?i:(?:^|[/\\])path[/\\]to(?:[/\\]|$))', r'(?i:^[a-z]:\\path\\)',  # /path/to/file, C:\Path\file
    r'^\[[^][]+\]$', r'^<[^<>]+>$', r'(?i:^n/a$)',  # [User specified]
    r'(?i:(?:replace|change)[-_ ]?(?:me|with)|insert[-_ ]?\w+[-_ ]?here)',
    r'(?i:(?<![a-z])your[-_]?(?:own|domain|company|organi[sz]ation|tenant|host|server|user|account|password|key|token|id|ip)(?![a-z]))',
    r'^X{4,}$', r'^[a-z]+-(?:X{4,}|0?12345678[0-9a-f]*)$',  # the id of something in a cloud
    r'(?i:(?:^|_)example$|(?:user|password|email)_test$)', r'^my(?:[A-Z][a-z]+)+$',  # blob_example, myDiskName
    r'(?i:\b(?:contoso(?:cloud)?|fabrikam)\b)', r'(?i:^domain\\)',  # DOMAIN\user
    r'(?i:^(?:[a-z]+://)?(?:[\w.-]+@|(?<=/))[\w.-]+\.(?:example|test|invalid)(?:/|$))')))  # these three belong to nobody (RFC 2606)
RE_EXAMPLE_DOMAIN = re.compile(r'(?:^|[@/\\.])example\.(?:com|net|org|edu)(?![\w.-])', re.IGNORECASE)
# example.com answers a web request, so there it is a value that works
RE_WEB_ADDRESS = re.compile(r'(https?://)?(?:www\.)?example\.(?:com|net|org)(?:/\S*)?', re.IGNORECASE)
RE_WEB_REQUEST = re.compile(r'\b(?:curl|wget|iwr|Invoke-(?:WebRequest|RestMethod))\b|curl', re.IGNORECASE)
RE_ASKS_FOR_VALUE = re.compile(r'\byou(?: will)? need to set\b|\bvalid \w+ to authenticate\b', re.IGNORECASE)
RE_NOT_NEEDED = re.compile(r'optional|additional|allows defining|might be required', re.IGNORECASE)
RE_PRIVATE_ADDRESS = re.compile(r'(?:10\.\d+|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d+\.\d+')
RE_COMPUTER = re.compile(r'(?!localhost$)[a-z][\w-]*(?:\.(?:local|lan|corp|internal))?', re.IGNORECASE)
RE_SHARE = re.compile(r'\\\\(?!localhost\\)[a-z][\w-]*\\', re.IGNORECASE)  # \\computer\share
RE_CLOUD_ID = re.compile(r'(?:project|account|tenant|subscription|client)[-_]id$', re.IGNORECASE)
RE_SCAN = re.compile('scan|sweep', re.IGNORECASE)
RE_NEW = re.compile('(?<![a-z])new(?![a-z])|creat', re.IGNORECASE)  # the test itself makes it
RE_FILLED_BY_SHELL = re.compile(r'%\w+%|\$(?:env:|HOME|\()')
RE_NTLM = re.compile('[0-9a-f]{32}', re.IGNORECASE)
RE_EVERYWHERE = re.compile('root|administrator|admin|system|guest', re.IGNORECASE)  # accounts that need no example
# An example that stands in a command and not in an input. The X behind mktemp are no example.
RE_EXAMPLE_IN_COMMAND = re.compile(r'(?i:(?<![\w}.:/\\])(?:[a-z]:)?[/\\]path[/\\]to(?:[/\\][\w.*-]*)*)|\b[a-z]+-X{6,}\b')

RE_DISTINCT = re.compile(r'(?=.*[\W\d_]).{6,}')  # an example that no other value holds by chance, as a plain word can be

# What an input is, told by the last word of its name
COMPUTER = {'host', 'hostname', 'computer', 'machine', 'server', 'dc', 'controller', 'ip', 'address', 'target', 'node'}
ACCOUNT = {'user', 'username', 'account', 'login', 'mailbox'}
SECRET = {'password', 'pass', 'passwd', 'pwd', 'hash', 'ntlm', 'secret', 'credential', 'credentials'}


def with_variables(entries, test):
    """
    Replace every value of a test that is only an example with a variable of Caldera.

    :param entries: Content of the file of the test: technique and all its tests
    :param test: The test, which is not changed
    :return: A copy of the test, and for each variable in it the text that explains it
    """
    tests = entries.get('atomic_tests') or [test]
    technique = entries['attack_technique']
    inputs, explained, examples = dict(test.get('input_arguments') or {}), {}, {}
    made_up = _made_up(test)
    for name in made_up:
        details = inputs[name] or {}
        same = list(dict.fromkeys(_meaning(other, name) for other in tests if name in _made_up(other)))
        number = same.index(_meaning(test, name)) + 1 if _meaning(test, name) in same else 1
        variable = VARIABLE % (technique, re.sub(r'[^\w-]', '_', name)) + (f'_{number}' if number > 1 else '')
        inputs[name] = dict(details, default='#{%s}' % variable)
        example = details.get('default')
        examples['' if example is None else str(example)] = inputs[name]['default']
        explained[variable] = ' '.join(str(details.get('description') or name).split()) + ('' if example is None else f' (example: {example})')
    for name in inputs.keys() - set(made_up):
        details = inputs[name] or {}
        if details.get('default') is None:
            inputs[name] = dict(details, default='' if RE_NOT_NEEDED.search(f'{name} {details.get("description")}') else None)
        elif isinstance(details['default'], str):
            inputs[name] = dict(details, default=_fill_in(details['default'], examples))

    def _variable_for(match):
        text = match[0]
        if re.search(r'mktemp', match.string[match.string.rfind('\n', 0, match.start()) + 1:match.start()]):
            return text
        variable = VARIABLE % (technique, re.sub(r'[^\w.-]+', '_', re.sub('X{6,}', '', text)).strip('_.-'))
        explained[variable] = f'instead of {text}'
        return '#{%s}' % variable

    def _in_commands(part, keys):
        return dict(part, **{key: RE_EXAMPLE_IN_COMMAND.sub(_variable_for, part[key]) for key in keys if part.get(key)})

    changed = dict(test, input_arguments=inputs, executor=_in_commands(test['executor'], ('command', 'cleanup_command')))
    if test.get('dependencies'):
        changed['dependencies'] = [_in_commands(part, ('prereq_command', 'get_prereq_command')) for part in test['dependencies']]
    return changed, explained


def _made_up(test):
    """Return the names of the inputs whose default is only an example, or that need a value and have none."""
    inputs = {name: details or {} for name, details in (test.get('input_arguments') or {}).items()}
    lines = [line for text in _texts(test) for line in text.split('\n')]
    made_up = [name for name, details in inputs.items() if _is_example(test, name, details, lines)]
    somewhere_else = {name for name in made_up if _is_a(COMPUTER, name) or _is_a(ACCOUNT, name)}
    for name, details in inputs.items():
        value = str(details.get('default') or '')
        if name in made_up or not value or RE_FILLED_BY_SHELL.search(value):
            continue
        joined = {sign: {other for other in made_up if any(pair in line for line in lines for pair in pairs)}
                  for sign, pairs in (('@', [f'#{{{name}}}@#{{{other}}}' for other in made_up]), ('.', [f'#{{{other}}}.#{{{name}}}' for other in made_up]))}
        if (somewhere_else and set(_words(name)) & SECRET and not RE_NEW.search(f'{name} {details.get("description")}')
                or joined['@'] and _is_a(ACCOUNT, name) and not RE_EVERYWHERE.fullmatch(value) or joined['.']):
            made_up.append(name)
    return made_up


def _is_example(test, name, details, lines):
    if details.get('default') is None:
        return not RE_NOT_NEEDED.search(f'{name} {details.get("description")}')
    value = str(details['default']).strip()
    if RE_EXAMPLE.search(value) or RE_SHARE.match(value) or RE_CLOUD_ID.search(name) or RE_ASKS_FOR_VALUE.search(str(details.get('description'))):
        return True
    if 'ntlm' in _words(name) and not RE_NTLM.fullmatch(value) and not RE_FILLED_BY_SHELL.search(value):
        return True
    if RE_EXAMPLE_DOMAIN.search(value):
        web = RE_WEB_ADDRESS.fullmatch(value)
        return not (web and (web[1] or any(RE_WEB_REQUEST.search(line) for line in lines if '#{%s}' % name in line)))
    if _is_a(COMPUTER, name):
        scans = RE_SCAN.search(f'{test.get("name")} {details.get("description")}')
        return bool(RE_COMPUTER.fullmatch(value) or RE_PRIVATE_ADDRESS.fullmatch(value) and not scans)
    return False


def _meaning(test, name):
    """Return what a value for an input depends on: tests with the same meaning can share one value. A password also needs its account."""
    defaults = {other: str((details or {}).get('default')) for other, details in (test.get('input_arguments') or {}).items()}
    belongs_to = [value for other, value in defaults.items() if _is_a(COMPUTER, other) or _is_a(ACCOUNT, other)] if set(_words(name)) & SECRET else []
    return (defaults[name], *belongs_to)


def _fill_in(value, examples):
    """Return a value with the variable for each example that stands in it as a whole word: name@made-up-project keeps the name."""
    for example, variable in examples.items():
        if RE_DISTINCT.fullmatch(example):
            value = variable.join(re.split(r'(?<![\w/\\-])%s(?![\w-])' % re.escape(example), value))
    return value


def _words(name):
    return [word.lower() for word in re.findall(r'[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+', name)]


def _is_a(kind, name):
    words = [word for word in _words(name) if word != 'name']
    return bool(words) and (words[-1] in kind)


def _texts(test):
    parts = [test['executor'].get('command'), test['executor'].get('cleanup_command')]
    parts += [part.get(key) for part in test.get('dependencies') or [] for key in ('prereq_command', 'get_prereq_command')]
    return [part for part in parts if part]
