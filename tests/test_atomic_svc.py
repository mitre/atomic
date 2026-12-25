import copy
import glob
import hashlib
import itertools
import json
import os
import re
import shlex
import shutil
import string
import subprocess
import pytest
import yaml
from collections import defaultdict
from unittest.mock import patch, MagicMock, AsyncMock, mock_open

from app.atomic_svc import AtomicService, ExtractionError, PLATFORMS, EXECUTORS, LINKS, OWN_SHELL, RE_VARIABLE, PREFIX_HASH_LEN


DUMMY_PAYLOAD_PATH = '/tmp/dummyatomicpayload'
DUMMY_PAYLOAD_CONTENT = 'Dummy payload content.'
PREFIX_HASH_LENGTH = 6


# ============================================================================
# Module-level constants
# ============================================================================

class TestModuleConstants:
    """Verify module-level constants are set correctly."""

    def test_platforms_mapping(self):
        assert PLATFORMS == {'windows': 'windows', 'macos': 'darwin', 'linux': 'linux'}

    def test_executors_mapping(self):
        assert EXECUTORS == {'command_prompt': 'cmd', 'sh': 'sh', 'powershell': 'psh', 'bash': 'sh'}

    def test_own_shells(self):
        """Each shell runs the text behind these words and then ends."""
        assert OWN_SHELL == {'cmd': 'cmd /c', 'sh': 'sh -c', 'bash': 'bash -c', 'psh': 'powershell -ExecutionPolicy Bypass -command'}

    def test_re_variable_pattern(self):
        m = RE_VARIABLE.search('#{my_var}')
        assert m is not None
        assert m.group(2) == 'my_var'

    def test_re_variable_no_match(self):
        assert RE_VARIABLE.search('no variables here') is None

    def test_re_variable_multiline(self):
        m = RE_VARIABLE.search('#{multi\nline}')
        assert m is not None
        assert m.group(2) == 'multi\nline'

    def test_prefix_hash_len(self):
        assert PREFIX_HASH_LEN == 6


class TestExtractionError:
    def test_is_exception(self):
        with pytest.raises(ExtractionError):
            raise ExtractionError('test')

    def test_inherits_from_exception(self):
        assert issubclass(ExtractionError, Exception)


# ============================================================================
# AtomicService init / config
# ============================================================================

class TestAtomicSvcConfig:
    def test_svc_config(self, atomic_svc):
        assert atomic_svc.repo_dir == 'plugins/atomic/data/atomic-red-team'
        assert atomic_svc.data_dir == 'plugins/atomic/data'
        assert atomic_svc.payloads_dir == 'plugins/atomic/payloads'

    def test_atomic_dir(self, atomic_svc):
        assert atomic_svc.atomic_dir == os.path.join('plugins', 'atomic')

    def test_technique_to_tactics_default_empty(self, atomic_svc):
        assert isinstance(atomic_svc.technique_to_tactics, defaultdict)
        assert len(atomic_svc.technique_to_tactics) == 0

    def test_processing_debug_default_false(self, atomic_svc):
        assert atomic_svc.processing_debug is False


# ============================================================================
# Path normalization
# ============================================================================

class TestNormalizePath:
    def test_normalize_windows_path(self):
        assert AtomicService._normalize_path('windows\\test\\path', 'windows') == 'windows/test/path'

    def test_normalize_posix_path(self):
        assert AtomicService._normalize_path('linux/test/path', 'linux') == 'linux/test/path'

    def test_normalize_darwin_path(self):
        assert AtomicService._normalize_path('macos/test/path', 'darwin') == 'macos/test/path'

    def test_normalize_windows_no_backslash(self):
        assert AtomicService._normalize_path('already/forward', 'windows') == 'already/forward'

    def test_normalize_empty_string(self):
        assert AtomicService._normalize_path('', 'windows') == ''
        assert AtomicService._normalize_path('', 'linux') == ''

    def test_normalize_nested_backslashes(self):
        assert AtomicService._normalize_path('a\\b\\c\\d', 'windows') == 'a/b/c/d'

    def test_normalize_linux_preserves_backslashes(self):
        # On linux, backslashes are NOT replaced
        assert AtomicService._normalize_path('path\\with\\backslash', 'linux') == 'path\\with\\backslash'


# ============================================================================
# Attachment handling
# ============================================================================

class TestHandleAttachment:
    def test_handle_attachment(self, atomic_svc, generate_dummy_payload, tmp_path):
        atomic_svc.payloads_dir = str(tmp_path / 'payloads')
        os.makedirs(atomic_svc.payloads_dir, exist_ok=True)
        target_hash = hashlib.md5(DUMMY_PAYLOAD_CONTENT.encode()).hexdigest()
        target_name = target_hash[:PREFIX_HASH_LENGTH] + '_dummyatomicpayload'
        target_path = os.path.join(atomic_svc.payloads_dir, target_name)
        assert atomic_svc._handle_attachment(generate_dummy_payload) == target_name
        assert os.path.isfile(target_path)
        with open(target_path, 'r') as f:
            file_data = f.read()
        assert file_data == DUMMY_PAYLOAD_CONTENT

    def test_handle_attachment_name_format(self, atomic_svc, generate_dummy_payload, tmp_path):
        atomic_svc.payloads_dir = str(tmp_path / 'payloads')
        os.makedirs(atomic_svc.payloads_dir, exist_ok=True)
        result = atomic_svc._handle_attachment(generate_dummy_payload)
        parts = result.split('_', 1)
        assert len(parts) == 2
        assert len(parts[0]) == PREFIX_HASH_LENGTH
        assert parts[1] == 'dummyatomicpayload'

    def test_handle_attachment_different_content_different_hash(self, atomic_svc, tmp_path):
        atomic_svc.payloads_dir = str(tmp_path / 'payloads')
        os.makedirs(atomic_svc.payloads_dir, exist_ok=True)
        path1 = str(tmp_path / 'payload_1')
        path2 = str(tmp_path / 'payload_2')
        with open(path1, 'w') as f:
            f.write('content_A')
        with open(path2, 'w') as f:
            f.write('content_B')
        name1 = atomic_svc._handle_attachment(path1)
        name2 = atomic_svc._handle_attachment(path2)
        assert name1 != name2


# ============================================================================
# Multiline command handling
# ============================================================================

def read_by_powershell(text):
    """The signs that PowerShell reads in a text in quotes, with each part that asks for a value as a pair."""
    in_lines = text[0] == '@'
    quote, inner = (text[1], '\n'.join(text.split('\n')[1:-1])) if in_lines else (text[0], text[1:-1])
    if quote == "'":
        return list(inner if in_lines else inner.replace("''", "'"))
    signs = []
    for code, tick, sign in re.findall(r'(\$\((?:[^()"]|"[^"]*"|\((?:[^()"]|"[^"]*")*\))*\))|(`?)([\s\S])', inner if in_lines else inner.replace('""', '`"')):
        assert in_lines or tick or code or sign not in '"\u201c\u201d\u201e', 'the text ends here'
        if code or sign == '$' and not tick:
            signs.append(('value', re.sub(r'[\s;]+', ' ', code)))
        else:
            signs.append('\n' if tick and sign == 'n' else sign)
    return signs


class TestHandleMultilineCommands:
    def test_handle_multiline_command_sh(self, multiline_command):
        target = 'command1; command2; command3'
        assert AtomicService._handle_multiline_commands(multiline_command, 'sh') == target

    def test_handle_multiline_command_cmd(self, multiline_command):
        target = 'command1 && command2 && command3'
        assert AtomicService._handle_multiline_commands(multiline_command, 'cmd') == target

    def test_handle_multiline_command_psh(self, multiline_command):
        target = 'command1; command2; command3'
        assert AtomicService._handle_multiline_commands(multiline_command, 'psh') == target

    def test_single_line_sh(self):
        assert AtomicService._handle_multiline_commands('single', 'sh') == 'single'

    def test_single_line_cmd(self):
        assert AtomicService._handle_multiline_commands('single', 'cmd') == 'single'

    def test_empty_command(self):
        assert AtomicService._handle_multiline_commands('', 'sh') == ''
        assert AtomicService._handle_multiline_commands('', 'cmd') == ''

    def test_handle_multiline_command_cmd_comments(self):
        commands = '\n'.join([
            'command1',
            'REM this is a comment',
            ' rem this is another comment',
            'command2',
            ' :: another comment',
            ':: another comment',
            ' @ REM another comment',
            'command3',
            '@rem more comments'
        ])
        want = 'command1 && command2 && command3'
        assert AtomicService._handle_multiline_commands(commands, 'cmd') == want

    def test_handle_multiline_command_shell_comments(self):
        commands = '\n'.join([
            'command1',
            '# comment',
            ' # comment',
            'command2',
            ';# comment',
            '; # comment',
            'echo thisis#notacomment',
            'echo thisis;#a comment',
            'command3 # trailing comment',
            'command4;#trailing comment',
            'command5; #trailing comment',
            'echo "this is # not a comment" # but this is',
            'echo "\'" can you \'"\' handle "complex # quotes" # but still find the comment; #? ##',
        ])
        want = 'command1; command2; echo thisis#notacomment; echo thisis; command3; command4; command5; ' \
            'echo "this is # not a comment"; echo "\'" can you \'"\' handle "complex # quotes"'
        assert AtomicService._handle_multiline_commands(commands, 'sh') == want

    def test_handle_multiline_command_powershell_comments(self):
        commands = '\n'.join([
            'command1',
            '# comment',
            ' # comment',
            'command2',
            ';# comment',
            '; # comment',
            'echo thisis#notacomment',
            'echo thisis;#a comment',
            'command3 # trailing comment',
            'command4;#trailing comment',
            'command5; #trailing comment',
            'echo "this is # not a comment" # but this is',
            'echo "\'" can you \'"\' han`"dle "complex # quotes" # but still find the comment; #? ##',
            'echo `"this is not actually a quote # so this comment should be removed `"',
        ])
        want = 'command1; command2; echo thisis#notacomment; echo thisis; command3; command4; command5; ' \
               'echo "this is # not a comment"; echo "\'" can you \'"\' han`"dle "complex # quotes"; ' \
               'echo `"this is not actually a quote'
        assert AtomicService._handle_multiline_commands(commands, 'psh') == want

    def test_handle_multiline_command_shell_semicolon(self):
        commands = '\n'.join([
            'command1',
            '# comment',
            ' # comment',
            'command2; ',
            'command3 ;',
            'command4;;',
            'command5'
        ])
        want = 'command1; command2; command3 ; command4;; command5'
        assert AtomicService._handle_multiline_commands(commands, 'sh') == want

    def test_handle_multiline_command_shell_loop(self):
        commands = '\n'.join([
            'for port in {1..65535};',
            '# comment',
            ' # comment',
            'do ',
            'innerloopcommand;',
            'innerloopcommand2',
            'done'
        ])
        want = 'for port in {1..65535}; do innerloopcommand; innerloopcommand2; done'
        assert AtomicService._handle_multiline_commands(commands, 'sh') == want

    def test_handle_multiline_command_shell_ifthen(self):
        commands = '\n'.join([
            'if condition; then',
            '# comment',
            ' # comment',
            'innercommand;',
            'innercommand2;',
            'fi'
        ])
        want = 'if condition; then innercommand; innercommand2; fi'
        assert AtomicService._handle_multiline_commands(commands, 'sh') == want

    def test_handle_multiline_command_no_extra_semicolon_after_fi(self):
        """Regression test for issue #3097: whitespace-only lines between a block that ends
        with 'fi;' and the next command must not produce a stray '; ' separator, which
        resulted in commands like 'fi;  ;  ip neighbour show'."""
        commands = 'if [ -x "$(command -v ip)" ]; then : ; else apt-get install iproute2 -y; fi;\n  \n  ip neighbour show'
        result = AtomicService._handle_multiline_commands(commands, 'sh')
        assert not re.search(r';\s+;', result), \
            f"Unexpected consecutive semicolons with only whitespace between them in: {result!r}"
        assert 'ip neighbour show' in result

    @pytest.mark.parametrize('commands, want', [
        ('if ($a)\n{ 1 }\nelseif ($b)\n{ 2 }\nELSE\n{ 3 }\n4', 'if ($a) { 1 } elseif ($b) { 2 } ELSE { 3 }; 4'),
        ('try\n{\n1\n} catch [A] {\n2\n}\ncatch {\n3\n}\nfinally {\n4\n}\n5', 'try { 1; } catch [A] { 2; } catch { 3; } finally { 4; }; 5'),
        ('do {\n1\n}\nwhile ($a)\n2', 'do { 1; } while ($a); 2'),
        ('do\n{ if ($a) { 1 }\n}\nuntil ($b)\n2', 'do { if ($a) { 1 }; } until ($b); 2'),
        ('DO\n{\n1\n}\nWHILE ($a)\n2', 'DO { 1; } WHILE ($a); 2'),
        ('function F\n{\n[CmdletBinding()]\nparam (\n[Parameter()]\n[string]$a,\n$b\n)\n1\n}\nF', 'function F { [CmdletBinding()] param ( [Parameter()] [string]$a, $b ); 1; }; F'),
        ('$a = @{\nb = 1\nc = @(\n1\n2\n)\n}\n3', '$a = @{ b = 1; c = @( 1; 2; ); }; 3'),
        ('$a = $(\n1\n2\n)\n3', '$a = $( 1; 2; ); 3'),
        ('a (\n$b.c(\n1\n)\n)\n2', 'a ( $b.c( 1 ) ); 2'),
        ('a ($b `{\n+ 1\n)\n2', 'a ($b `{ + 1 ); 2'),
        ('a |\nb\n| c\n1', 'a | b | c; 1'),
        ('a b,\nc\n1', 'a b, c; 1'),
        ('$a =\n1,\n2 +\n3\n4', '$a = 1, 2 + 3; 4'),
        ('a `\n-b `\n-c\n1', 'a -b -c; 1'),
        ('<# it\'s\n# one #>\n1 # don\'t\n2 # don\'t\n3', '1; 2; 3'),
        ('<# one #>\n1\n<# two #>\n2', '1; 2'),
        ('if ($a)  \n  {  \n  1 }  \n  else  \n  { 2 }\n3', 'if ($a) { 1 } else { 2 }; 3'),
        (' '.join(f'"{n}"' for n in range(12)) + ' |\na\nb', ' '.join(f'"{n}"' for n in range(12)) + ' | a; b'),
        ('$a = @{\nb=\n1\n"c"=\n2\n}\n$d.e +=\n3\n$f[0]=\n4\n5', '$a = @{ b= 1; "c"= 2; }; $d.e += 3; $f[0]= 4; 5'),
    ])
    def test_a_powershell_statement_on_several_lines_stays_whole(self, commands, want):
        """There is no ; inside of a statement, and one behind it."""
        assert re.sub(' +', ' ', AtomicService._handle_multiline_commands(commands, 'psh')) == want

    @pytest.mark.parametrize('operator', [
        '-and', '-or', '-xor', '-not', '-eq', '-ne', '-gt', '-ge', '-lt', '-le', '-like', '-notlike', '-match', '-notmatch', '-contains',
        '-notcontains', '-in', '-notin', '-replace', '-split', '-join', '-ceq', '-IMATCH', '+', '=', '|', ','
    ])
    def test_a_powershell_statement_goes_on_behind_an_operator(self, operator):
        assert AtomicService._handle_multiline_commands(f'$a {operator}\n$b\n1', 'psh') == f'$a {operator} $b; 1'

    @pytest.mark.parametrize('line, following', [
        ('elsewhere', 'catchall'), ('if ($a) { 1 }', 'while ($b) { 2 }'), ('a 1', 'while ($b) { 2 }'), ('do { 1 } until ($a)', 'while ($b) { 2 }'),
        ('$a++', '2'), ('a -Force', '2'), ('a -Brand', '2'), ('a *', '2'), ('a "(" \'{\' `( `{', '2'), ('$a[0]', '[int]$b = 1'), ('a ${b}', '(c)'),
        ('a -b ZQ=', 'c d'), ('a -b ZQ==', 'c d'), ('a ======', '2'), ('$a = b $c=', '2'), ('if ($a) { b (c (d)) -f', '2'), ('a | b -Replace', '2'), ('return', '2'),
        ('a {b} ZQ=', '2'), ('return a -b $c=', '2'), ('$a = b #{c} *', '2')
    ])
    def test_a_powershell_statement_ends_with_its_line(self, line, following):
        assert AtomicService._handle_multiline_commands(f'{line}\n{following}', 'psh') == f'{line}; {following}'

    @pytest.mark.parametrize('text, want', [
        ('@"\n  if (1) {\n\n # it\'s `"3" ; #> <#\n}\n"@', '"  if (1) {`n`n # it\'s `"3`" ; #> <#`n}"'),
        ('@"\n"" $a `$b `\n$($c.d("e") + ")"\n"f") \u201cg\n"@', '"`"`" $a `$b `n$($c.d("e") + ")"; "f") `\u201cg"'),
        ("@' \nit's ''3\n# `n $1 \"2\"\n'@", '"it\'s \'\'3`n# ``n `$1 `"2`""'),
        ('@"\n"@', '""'), ("@'\n\n'@", '""'),
        ("'one\n  # ''two''\n\n($three \"'", '"one`n  # \'two\'`n`n(`$three `""'),
        ('"one `"\n""two"" # $(3)`\n{"', '"one `"`n""two"" # $(3)`n{"'),
        ('"\'$HOME\' is\nit\'\'s"', '"\'$HOME\' is`nit\'\'s"'),
    ])
    def test_a_powershell_text_on_several_lines_is_written_on_one(self, text, want):
        """An agent gets a command without its line breaks. The text means the same: nothing in it is a command or a comment."""
        assert AtomicService._handle_multiline_commands(f'a\n$b = {text}\nc {text} # d\ne', 'psh') == f'a; $b = {want}; c {want}; e'
        assert read_by_powershell(want) == read_by_powershell(text)

    @pytest.mark.parametrize('sign', string.punctuation)
    @pytest.mark.parametrize('start, end', [('"', '"'), ("'", "'"), ('@"\n', '\n"@'), ("@'\n", "\n'@")])
    def test_every_sign_in_a_powershell_text_keeps_its_meaning(self, start, end, sign):
        """Each sign is there twice: a quote ends no text then."""
        text = f'{start}{sign * 2}$HOME{sign * 2} a\n{sign * 2} b {sign * 2}{end}'
        joined = AtomicService._handle_multiline_commands(text, 'psh')
        assert '\n' not in joined
        assert read_by_powershell(joined) == read_by_powershell(text)

    WITH_A_DOT = ['"b"', '(c)', '$d', '$e[0]', '${f}', '$g.h']

    @pytest.mark.parametrize('line', [*WITH_A_DOT, *(f'$z = {line}' for line in WITH_A_DOT), 'if ($z) { $a', '$z + $a', '$z.\nb(1)'])
    def test_a_name_follows_its_dot(self, line):
        want = line.replace('\n', '')
        assert AtomicService._handle_multiline_commands(f'a\n{line}.\n  Length\n1', 'psh') == f'a; {want}.  Length; 1'

    @pytest.mark.parametrize('line', ['a', 'a b', 'cd .', *(f'a -b {line}' for line in WITH_A_DOT if '{' not in line), '$z = a (b $c)', 'a; b "c"', 'a | b "c"'])
    def test_a_dot_behind_a_command_asks_for_no_name(self, line):
        """There is a space behind the dot, as there was a line break: "a". ; b is no property of "a"."""
        assert AtomicService._handle_multiline_commands(f'{line}.\nb', 'psh') == f'{line}. ; b'

    @pytest.mark.parametrize('sign', string.punctuation)
    def test_no_sign_at_the_end_of_a_command_takes_in_the_next_one(self, sign):
        """The next line is a command of its own. Only a quote without a partner and a & leave open what follows."""
        goes_on, not_clear = sign in '({,|`', sign in '"\'&'
        for argument in ('b', '"b"', "'b'", '$b', '$b.c', '$b[0]', '(b)', '-b', 'b ', '"b" ', '$b ', '(b (c)) '):
            for line in (f'a {argument}{sign}', f'$z = a {argument}{sign}', f'if ($z) {{ a {argument}{sign}', f'z | a {argument}{sign}'):
                try:
                    joined = AtomicService._handle_multiline_commands(f'{line}\nthe_command 1', 'psh')
                except ExtractionError:
                    assert not_clear, line
                    continue
                assert goes_on or re.search(r';\s*the_command 1$', joined), line

    UNCLEAR = [
        *(f'"a" {operator}\n$b' for operator in ('-f', '-as', '-is', '-isnot', '-band', '-bor', '-bxor', '-bnot', '-shl', '-shr', '-', '*', '/', '%', '==')),
        '"a"+\n$b', '$a+\n$b', '1..\n5', '$a + 5.\nb',
        '[OutputType([int])]\n[CmdletBinding()]\nparam()', 'if\n($a) { 1 }', 'try { 1 } catch\n[A] { 2 }', 'function F\n($a) { 1 }', 'return $a.\nLength',
        'a "$(\n"b"\n)"', 'a \u201cit\'s\u201d\nb', 'a \u201cit\'s\u201d\nb \u201cit\'s\u201d', 'a "b\nc'
    ]

    @pytest.mark.parametrize('text', UNCLEAR)
    def test_a_text_that_is_not_clear_is_not_joined(self, text):
        with pytest.raises(ExtractionError):
            AtomicService._handle_multiline_commands(text, 'psh')

    @pytest.mark.parametrize('commands, want', [
        ('if false\nthen\n  echo 1\nelse\n  echo 2\nfi\necho 3', '2\n3\n'), ('if false; then echo 1; else\necho 2\nfi', '2\n'),
        ('echo or else\necho 2', 'or else\n2\n'), ('for i in 1 2\ndo\n  echo $i\ndone', '1\n2\n'),
    ])
    def test_a_statement_of_sh_on_several_lines_runs(self, commands, want):
        joined = AtomicService._handle_multiline_commands(commands, 'sh')
        assert '\n' not in joined
        assert subprocess.run(['sh', '-c', joined], capture_output=True, text=True).stdout == want

    def test_whitespace_only_lines(self):
        commands = '\n'.join(['cmd1', '   ', 'cmd2'])
        result = AtomicService._handle_multiline_commands(commands, 'sh')
        assert 'cmd1' in result
        assert 'cmd2' in result


# ============================================================================
# Concatenate shell commands
# ============================================================================

class TestConcatenateShellCommands:
    def test_empty_list(self):
        assert AtomicService._concatenate_shell_commands([]) == ''

    def test_single_command(self):
        assert AtomicService._concatenate_shell_commands(['echo hello']) == 'echo hello'

    def test_multiple_commands(self):
        result = AtomicService._concatenate_shell_commands(['cmd1', 'cmd2', 'cmd3'])
        assert result == 'cmd1; cmd2; cmd3'

    def test_line_ending_with_do(self):
        result = AtomicService._concatenate_shell_commands(['for i in x; do', 'echo $i', 'done'])
        assert result == 'for i in x; do echo $i; done'

    def test_line_ending_with_then(self):
        result = AtomicService._concatenate_shell_commands(['if true; then', 'echo yes', 'fi'])
        assert result == 'if true; then echo yes; fi'

    def test_line_ending_with_semicolon(self):
        result = AtomicService._concatenate_shell_commands(['cmd1;', 'cmd2'])
        assert result == 'cmd1; cmd2'

    def test_last_line_no_trailing_semicolon(self):
        result = AtomicService._concatenate_shell_commands(['cmd1', 'cmd2'])
        assert not result.endswith('; ')


# ============================================================================
# Remove DOS comment lines
# ============================================================================

class TestRemoveDosCommentLines:
    def test_remove_rem_comment(self):
        lines = ['command1', 'REM comment', 'command2']
        result = AtomicService._remove_dos_comment_lines(lines)
        assert result == ['command1', 'command2']

    def test_remove_lowercase_rem(self):
        lines = ['rem comment', 'command']
        result = AtomicService._remove_dos_comment_lines(lines)
        assert result == ['command']

    def test_remove_double_colon_comment(self):
        lines = [':: comment', 'command']
        result = AtomicService._remove_dos_comment_lines(lines)
        assert result == ['command']

    def test_remove_at_rem(self):
        lines = ['@rem comment', 'command']
        result = AtomicService._remove_dos_comment_lines(lines)
        assert result == ['command']

    def test_keep_non_comments(self):
        lines = ['echo hello', 'dir']
        result = AtomicService._remove_dos_comment_lines(lines)
        assert result == lines

    def test_empty_list(self):
        assert AtomicService._remove_dos_comment_lines([]) == []


# ============================================================================
# Remove shell comments
# ============================================================================

class TestRemoveShellComments:
    def test_remove_line_comment(self):
        lines = ['# this is a comment', 'echo hello']
        result = AtomicService._remove_shell_comments(lines, 'sh')
        assert result == ['echo hello']

    def test_remove_trailing_comment(self):
        lines = ['echo hello # comment']
        result = AtomicService._remove_shell_comments(lines, 'sh')
        assert result == ['echo hello']

    def test_preserve_hash_in_quotes(self):
        lines = ['echo "this # is not a comment"']
        result = AtomicService._remove_shell_comments(lines, 'sh')
        assert result == ['echo "this # is not a comment"']

    def test_psh_escaped_quotes(self):
        lines = ['echo `"not a real quote # comment `"']
        result = AtomicService._remove_shell_comments(lines, 'psh')
        assert result == ['echo `"not a real quote']

    def test_sh_escaped_quotes(self):
        lines = ["echo \\'not a real quote # comment \\'"]
        result = AtomicService._remove_shell_comments(lines, 'sh')
        # The escaped quotes should be removed during processing, leaving the # as a comment
        assert len(result) == 1

    def test_semicolon_comment(self):
        lines = ['echo hello;# comment']
        result = AtomicService._remove_shell_comments(lines, 'sh')
        assert result == ['echo hello']

    def test_empty_lines(self):
        assert AtomicService._remove_shell_comments([], 'sh') == []


# ============================================================================
# Default inputs
# ============================================================================

class TestUseDefaultInputs:
    def test_use_default_inputs(self, atomic_svc, atomic_test):
        platform = 'windows'
        string_to_analyze = '#{recon_commands} -a'
        test = atomic_test
        test['input_arguments']['recon_commands']['default'] = \
            'PathToAtomicsFolder\\T1016\\src\\nonexistent-qakbot.bat'
        got = atomic_svc._use_default_inputs(test=test,
                                             platform=platform,
                                             string_to_analyse=string_to_analyze)
        assert got[0] == 'PathToAtomicsFolder\\T1016\\src\\nonexistent-qakbot.bat -a'
        assert got[1] == []

    def test_use_default_inputs_empty_string(self, atomic_svc, atomic_test):
        platform = 'windows'
        string_to_analyze = ''
        got = atomic_svc._use_default_inputs(test=atomic_test,
                                             platform=platform,
                                             string_to_analyse=string_to_analyze)
        assert got[0] == ''
        assert got[1] == []

    def test_use_default_inputs_nil_valued(self, atomic_svc, atomic_test):
        platform = 'windows'
        string_to_analyze = '#{recon_commands}'
        test = atomic_test
        test['input_arguments']['recon_commands']['default'] = ''
        got = atomic_svc._use_default_inputs(test=test,
                                             platform=platform,
                                             string_to_analyse=string_to_analyze)
        assert got[0] == ''
        assert got[1] == []

    def test_use_default_inputs_multiple_variables(self, atomic_svc):
        test = {
            'input_arguments': {
                'var_a': {'default': 'ALPHA'},
                'var_b': {'default': 'BETA'},
            },
            'executor': {'command': '#{var_a} #{var_b}', 'name': 'sh'}
        }
        got = atomic_svc._use_default_inputs(test=test, platform='linux',
                                             string_to_analyse='#{var_a} and #{var_b}')
        assert got[0] == 'ALPHA and BETA'

    def test_use_default_inputs_no_variables(self, atomic_svc, atomic_test):
        got = atomic_svc._use_default_inputs(test=atomic_test, platform='linux',
                                             string_to_analyse='plain command')
        assert got[0] == 'plain command'
        assert got[1] == []

    def test_use_default_inputs_reserved_parameter(self, atomic_svc, atomic_test):
        """A variable that the test does not declare, such as #{server} or #{paw}, is left for Caldera to fill in."""
        got = atomic_svc._use_default_inputs(test=atomic_test, platform='linux',
                                             string_to_analyse='curl #{server}/file')
        assert got[0] == 'curl #{server}/file'

    def test_use_default_inputs_integer_default(self, atomic_svc):
        """Default value that is an integer should be converted to string."""
        test = {
            'input_arguments': {
                'port': {'default': 8080},
            },
            'executor': {'command': 'nc -l #{port}', 'name': 'sh'}
        }
        got = atomic_svc._use_default_inputs(test=test, platform='linux',
                                             string_to_analyse='nc -l #{port}')
        assert got[0] == 'nc -l 8080'

    @pytest.mark.parametrize('command, expected', [
        ('net localgroup #{user} /add', 'net localgroup alice /add'),
        ('curl #{server}/#{user}', 'curl #{server}/alice'),
        ('net group "#{group}" #{user}', 'net group "Domain Admins" alice'),
        ('ping server; echo #{undeclared}', 'ping server; echo #{undeclared}'),
        ('login #{user} #{password}', 'login alice #{password}'),
        ('type #{file}', 'type C:\\alice.txt'),
        ('echo #{itself}', 'echo #{itself}'),
    ], ids=['word_of_a_reserved_name', 'beside_a_reserved_variable', 'own_input_with_a_reserved_name',
            'undeclared', 'without_a_default', 'default_with_another_input', 'default_that_names_itself'])
    def test_use_default_inputs_fills_in_what_has_a_default(self, atomic_svc, command, expected):
        test = {'input_arguments': {'user': {'default': 'alice'}, 'group': {'default': 'Domain Admins'},
                                    'password': {'default': None}, 'file': {'default': 'C:\\#{user}.txt'},
                                    'itself': {'default': '#{itself}'}}}
        assert atomic_svc._use_default_inputs(test, 'windows', command) == (expected, [])


class TestEveryAtomicTestOnDisk:
    """Checks what the import makes of every test in the Atomic Red Team repository of this Caldera."""

    AT_LEAST = 1614  # automated tests in the repository of August 2024; it only grows
    AT_LEAST_WITH_PREREQS = 468  # those of them with a prereq that can be installed without a person
    AT_LEAST_IN_POWERSHELL = 1958  # commands, cleanups and parts of a prereq. Two more have a quote that never ends: they are not joined

    @pytest.fixture
    def tests_on_disk(self, atomic_svc, monkeypatch):
        """The name of the file and the content of each automated test."""
        repository = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data', 'atomic-red-team')
        files = sorted(glob.glob(os.path.join(repository, 'atomics', 'T*', 'T*.yaml')))
        if not files:
            pytest.skip('Atomic Red Team was not downloaded')
        atomic_svc.repo_dir = repository
        monkeypatch.setattr(atomic_svc, '_handle_attachment', os.path.basename)
        tests = []
        for file in files:
            with open(file, encoding='utf-8') as f:
                tests += [(file, t) for t in yaml.safe_load(f)['atomic_tests'] if t['executor']['name'] != 'manual']
        assert len(tests) >= self.AT_LEAST
        return tests

    async def test_a_command_holds_every_input_of_its_test(self, atomic_svc, tests_on_disk):
        """An input is filled in with its default. One without a default stays open for Caldera, and nothing is cut off there."""
        wrong = []
        for file, test in tests_on_disk:
            defaults = {name: value.get('default') for name, value in (test.get('input_arguments') or {}).items()}
            for part in ('command', 'cleanup_command'):
                text = test['executor'].get(part) or ''
                for platform in test['supported_platforms']:
                    ready, _ = await atomic_svc._prepare_cmd(test, PLATFORMS.get(platform, 'unknown'),
                                                             EXECUTORS.get(test['executor']['name'], 'unknown'), text)
                    still_open = {name for _, name in RE_VARIABLE.findall(ready)}
                    wrong += [(file, test['name'], part, name) for name in still_open if defaults.get(name) is not None]
                    without_default = {name for _, name in RE_VARIABLE.findall(text) if defaults.get(name) is None}
                    wrong += [(file, test['name'], part, name) for name in without_default - still_open]
                    if 'None' in ready and 'None' not in text + ''.join(map(str, filter(None, defaults.values()))):
                        wrong.append((file, test['name'], part, 'None'))
        assert wrong == []

    async def test_every_powershell_text_stays_whole(self, atomic_svc, tests_on_disk):
        """The joined lines are one line. Nothing is lost, every text on several lines means the same, and no ; is where a statement goes on."""
        separator_inside = re.compile(r'[({,|=]\s*;|;\s*(?:[{|]|(?:else|elseif|catch|finally|until|param)\b)|\bparam\s*\([^()]*;', re.IGNORECASE)
        quoted_or_comment = re.compile(r"""@(["']) *\n(?:.*\n)*?\1@|'[^']*'|"[^"]*"|(?:^|\s)#(?!{).*""")
        text_or_comment = re.compile(r"""'[^']*'|"(?:`.|[^"`])*"|<#[\s\S]*?#>|(?:^|[\s;])#(?!{).*""", re.MULTILINE)
        found, wrong = 0, []
        for file, test in tests_on_disk:
            executor = test['executor']
            prereqs = [part for dependence in test.get('dependencies') or [] for part in (dependence.get('prereq_command'), dependence.get('get_prereq_command'))]
            texts = [executor.get('command'), executor.get('cleanup_command')] if executor['name'] == 'powershell' else []
            texts += prereqs if (test.get('dependency_executor_name') or executor['name']) == 'powershell' else []
            for text in filter(None, texts):
                try:
                    joined = AtomicService._handle_multiline_commands(text, 'psh')
                except ExtractionError:
                    continue
                found += 1
                code, same_text = text, True
                for part in [match[0] for match in quoted_or_comment.finditer(text) if '\n' in match[0] and match[0].strip()[0] != '#']:
                    on_one_line = AtomicService._powershell_text_on_one_line(part)
                    same_text &= on_one_line in joined and read_by_powershell(on_one_line) == read_by_powershell(part)
                    code = code.replace(part, on_one_line)
                code = text_or_comment.sub(lambda match: '' if match[0].strip()[0] in '<#' else match[0], code)
                lost = re.sub(r'[\s;`]', '', joined) != re.sub(r'[\s;`]', '', code)
                if lost or not same_text or '\n' in joined or separator_inside.search(re.sub(r'"(?:`.|[^"`])*"|\'[^\']*\'', '""', joined)):
                    wrong.append((file, test['name'], text))
        assert found >= self.AT_LEAST_IN_POWERSHELL
        assert wrong == []

    async def test_a_command_starts_with_the_prereqs_of_its_test(self, atomic_svc, tests_on_disk):
        """Every test can be imported. Its shells get the text of each prereq whole and in the order of the file, then its command runs."""
        with_prereqs, wrong = 0, []
        for file, test in tests_on_disk:
            test = copy.deepcopy(test)
            test['executor']['command'] = 'the_command'
            executor = EXECUTORS[test['executor']['name']]
            prereq_name = test.get('dependency_executor_name') or test['executor']['name']
            shell = prereq_name if prereq_name in OWN_SHELL else EXECUTORS[prereq_name]
            for platform in {PLATFORMS.get(name, 'unknown') for name in test['supported_platforms']}:
                command, _, _ = await atomic_svc._prepare_executor(test, platform, executor)
                texts = []
                for dependence in test.get('dependencies') or []:
                    check, install = [(await atomic_svc._prepare_cmd(test, platform, EXECUTORS[prereq_name], dependence.get(part) or ''))[0]
                                      for part in ('prereq_command', 'get_prereq_command')]
                    try:
                        await atomic_svc._prereq_formater(check, install, shell, executor, '')
                        texts += [(shell, check.rstrip()), (shell, install.rstrip())]
                    except ExtractionError:  # only a person can do it
                        continue
                if shells_of(command, executor) != (FORM[executor](len(texts) // 2), texts):
                    wrong.append((file, test['name'], platform))
            with_prereqs += command != 'the_command'
        assert with_prereqs >= self.AT_LEAST_WITH_PREREQS
        assert wrong == []


# ============================================================================
# catch_path_to_atomics_folder
# ============================================================================

class TestCatchPathToAtomicsFolder:
    def test_no_path_in_string(self, atomic_svc):
        result, payloads = atomic_svc._catch_path_to_atomics_folder('no path here', 'linux')
        assert result == 'no path here'
        assert payloads == []

    def test_path_with_nonexistent_file(self, atomic_svc):
        cmd = '$PathToAtomicsFolder/T1234/src/nonexistent.sh'
        result, payloads = atomic_svc._catch_path_to_atomics_folder(cmd, 'linux')
        # Since the file doesn't exist, it should remain unchanged
        assert result == cmd
        assert payloads == []

    def test_path_with_backslash_windows(self, atomic_svc):
        cmd = 'PathToAtomicsFolder\\T1234\\src\\nonexistent.bat'
        result, payloads = atomic_svc._catch_path_to_atomics_folder(cmd, 'windows')
        # File doesn't exist, so no replacement
        assert payloads == []


# ============================================================================
# gen_single_match_tactic_technique (generator)
# ============================================================================

class TestGenSingleMatchTacticTechnique:
    def test_basic_match(self, mitre_json_data):
        results = list(AtomicService._gen_single_match_tactic_technique(mitre_json_data))
        # T1016 -> discovery, T1059 -> execution + persistence
        assert ('discovery', 'T1016') in results
        assert ('execution', 'T1059') in results
        assert ('persistence', 'T1059') in results

    def test_skips_non_attack_patterns(self, mitre_json_data):
        results = list(AtomicService._gen_single_match_tactic_technique(mitre_json_data))
        # S0001 is malware type, should not appear
        assert all(ext_id != 'S0001' for _, ext_id in results)

    def test_skips_non_mitre_sources(self, mitre_json_data):
        results = list(AtomicService._gen_single_match_tactic_technique(mitre_json_data))
        assert all(ext_id != 'X9999' for _, ext_id in results)

    def test_empty_json(self):
        results = list(AtomicService._gen_single_match_tactic_technique({}))
        assert results == []

    def test_empty_objects(self):
        results = list(AtomicService._gen_single_match_tactic_technique({'objects': []}))
        assert results == []

    def test_object_without_external_references(self):
        data = {'objects': [{'type': 'attack-pattern'}]}
        results = list(AtomicService._gen_single_match_tactic_technique(data))
        assert results == []

    def test_object_without_kill_chain_phases(self):
        data = {'objects': [{
            'type': 'attack-pattern',
            'external_references': [{'source_name': 'mitre-attack', 'external_id': 'T0001'}]
        }]}
        results = list(AtomicService._gen_single_match_tactic_technique(data))
        assert results == []


# ============================================================================
# populate_dict_techniques_tactics
# ============================================================================

class TestPopulateDictTechniquesTactics:
    @pytest.mark.asyncio
    async def test_populates_mapping(self, atomic_svc, mitre_json_data):
        mock_file = mock_open(read_data=json.dumps(mitre_json_data))
        with patch('builtins.open', mock_file), patch('os.path.isfile', return_value=True):
            await atomic_svc._populate_dict_techniques_tactics()

        assert 'T1016' in atomic_svc.technique_to_tactics
        assert 'discovery' in atomic_svc.technique_to_tactics['T1016']
        assert 'T1059' in atomic_svc.technique_to_tactics
        assert 'execution' in atomic_svc.technique_to_tactics['T1059']
        assert 'persistence' in atomic_svc.technique_to_tactics['T1059']


# ============================================================================
# clone_atomic_red_team_repo
# ============================================================================

class TestCloneAtomicRedTeamRepo:
    @pytest.mark.asyncio
    async def test_clone_default_url(self, atomic_svc):
        with patch('os.path.exists', return_value=False), \
             patch('app.atomic_svc.run') as mock_call:
            await atomic_svc.clone_atomic_red_team_repo()
            mock_call.assert_called_once()
            args = mock_call.call_args[0][0]
            assert 'https://github.com/redcanaryco/atomic-red-team.git' in args

    @pytest.mark.asyncio
    async def test_clone_custom_url(self, atomic_svc):
        with patch('os.path.exists', return_value=False), \
             patch('app.atomic_svc.run') as mock_call:
            await atomic_svc.clone_atomic_red_team_repo(repo_url='https://example.com/fork.git')
            args = mock_call.call_args[0][0]
            assert 'https://example.com/fork.git' in args

    @pytest.mark.asyncio
    async def test_clone_skips_when_exists(self, atomic_svc):
        with patch('os.path.exists', return_value=True), \
             patch('os.listdir', return_value=['some_file']), \
             patch('app.atomic_svc.run') as mock_call:
            await atomic_svc.clone_atomic_red_team_repo()
            assert 'clone' not in [call.args[0][1] for call in mock_call.call_args_list]

    @pytest.mark.asyncio
    async def test_clone_runs_when_dir_empty(self, atomic_svc):
        with patch('os.path.exists', return_value=True), \
             patch('os.listdir', return_value=[]), \
             patch('app.atomic_svc.run') as mock_call:
            await atomic_svc.clone_atomic_red_team_repo()
            mock_call.assert_called_once()


# ============================================================================
# prepare_cmd
# ============================================================================

class TestPrepareCmd:
    @pytest.mark.asyncio
    async def test_basic_prepare(self, atomic_svc, atomic_test_linux):
        cmd, payloads = await atomic_svc._prepare_cmd(
            atomic_test_linux, 'linux', 'sh',
            'whoami > #{output_file}'
        )
        assert '/tmp/output.txt' in cmd
        assert payloads == []

    @pytest.mark.asyncio
    async def test_multiline_prepare(self, atomic_svc, atomic_test_linux):
        cmd, payloads = await atomic_svc._prepare_cmd(
            atomic_test_linux, 'linux', 'sh',
            'line1\nline2\nline3'
        )
        assert '; ' in cmd or cmd == 'line1; line2; line3'

    @pytest.mark.asyncio
    async def test_empty_command(self, atomic_svc, atomic_test_linux):
        cmd, payloads = await atomic_svc._prepare_cmd(
            atomic_test_linux, 'linux', 'sh', ''
        )
        assert cmd == ''
        assert payloads == []

    @pytest.mark.parametrize('executor', sorted(set(EXECUTORS.values())))
    @pytest.mark.parametrize('command', ['tool #{flags} /outfile:#{out}', '#{flags} -v', 'tool;#{flags}', 'tool "a b" #{flags}'])
    async def test_an_input_without_a_default_cuts_nothing_off(self, atomic_svc, command, executor):
        test = {'input_arguments': {'flags': {'default': None}, 'out': {}}}
        assert await atomic_svc._prepare_cmd(test, 'windows', executor, command) == (command, [])

    @pytest.mark.parametrize('executor', ['sh', 'psh'])
    async def test_a_comment_behind_an_input_is_removed(self, atomic_svc, executor):
        command = 'tool #{flags} # needs #{out}\n# #{out}'
        assert await atomic_svc._prepare_cmd({}, 'windows', executor, command) == ('tool #{flags}', [])

    @pytest.mark.parametrize('text', TestHandleMultilineCommands.UNCLEAR)
    async def test_a_text_that_is_not_clear_stays_as_it_was(self, atomic_svc, caplog, text):
        """There is a ; behind each line, and the log names the test."""
        assert await atomic_svc._prepare_cmd({'name': 'the_test'}, 'windows', 'psh', text) == (text.replace('\n', '; '), [])
        assert [record.levelname for record in caplog.records] == ['WARNING'] and 'the_test' in caplog.text

    async def test_a_text_on_one_line_is_always_clear(self, atomic_svc, caplog):
        for line in ('a \u201cb\u201d', 'a b\'s', '"a" -f', 'a.'):
            assert await atomic_svc._prepare_cmd({'name': 'the_test'}, 'windows', 'psh', f'{line}\n') == (line, [])
        assert not caplog.records


# ============================================================================
# prepare_executor
# ============================================================================

class TestPrepareExecutor:
    @pytest.mark.asyncio
    async def test_basic_executor(self, atomic_svc, atomic_test_linux):
        command, cleanup, payloads = await atomic_svc._prepare_executor(
            atomic_test_linux, 'linux', 'sh'
        )
        assert 'whoami' in command
        assert payloads == []

    @pytest.mark.asyncio
    async def test_executor_with_cleanup(self, atomic_svc):
        test = {
            'name': 'test',
            'input_arguments': {},
            'executor': {
                'command': 'mkdir /tmp/test_dir',
                'cleanup_command': 'rm -rf /tmp/test_dir',
                'name': 'sh'
            }
        }
        command, cleanup, payloads = await atomic_svc._prepare_executor(test, 'linux', 'sh')
        assert 'mkdir' in command
        assert 'rm -rf' in cleanup

    @pytest.mark.asyncio
    async def test_executor_no_cleanup(self, atomic_svc, atomic_test_linux):
        command, cleanup, payloads = await atomic_svc._prepare_executor(
            atomic_test_linux, 'linux', 'sh'
        )
        assert cleanup == ''

    @pytest.mark.asyncio
    async def test_executor_with_dependencies_extraction_error(self, atomic_svc):
        """Dependencies that can't be automated should be skipped gracefully."""
        test = {
            'name': 'test_with_dep',
            'input_arguments': {},
            'dependencies': [
                {
                    'prereq_command': 'echo "Run this manually"; exit 1',
                    'get_prereq_command': 'echo "Sorry, cannot automate"',
                }
            ],
            'executor': {
                'command': 'echo hello',
                'name': 'sh'
            }
        }
        command, cleanup, payloads = await atomic_svc._prepare_executor(test, 'linux', 'sh')
        # Even though the prereq fails, we still get the command
        assert 'echo hello' in command


# ============================================================================
# save_ability
# ============================================================================

class TestSaveAbility:
    @pytest.mark.asyncio
    async def test_save_ability_creates_file(self, atomic_svc, atomic_entries, tmp_path):
        atomic_svc.data_dir = str(tmp_path / 'data')
        atomic_svc.payloads_dir = str(tmp_path / 'payloads')
        os.makedirs(atomic_svc.payloads_dir, exist_ok=True)
        atomic_svc.technique_to_tactics = defaultdict(list, {'T1016': ['discovery']})
        atomic_svc.repo_dir = str(tmp_path / 'repo')

        test = {
            'name': 'Test Ability',
            'description': 'A test',
            'supported_platforms': ['linux'],
            'input_arguments': {},
            'executor': {
                'command': 'whoami',
                'name': 'sh'
            }
        }
        result = await atomic_svc._save_ability(atomic_entries, test)
        assert result is True
        ability_dir = os.path.join(atomic_svc.data_dir, 'abilities', 'discovery')
        assert os.path.isdir(ability_dir)
        files = os.listdir(ability_dir)
        assert len(files) == 1
        assert files[0].endswith('.yml')

    async def test_save_ability_with_an_empty_part(self, atomic_svc, atomic_entries, tmp_path):
        """Every part of a test except for the needed ones can be there without a value."""
        needed = {'name', 'supported_platforms', 'executor', 'command'}
        atomic_svc.data_dir = str(tmp_path)
        test = dict(name='full', description='all parts', supported_platforms=['linux'],
                    input_arguments=dict(file=dict(description='a file', type='path', default='/tmp/file')),
                    dependency_executor_name='sh',
                    dependencies=[dict(description='the file', prereq_command='if [ -f #{file} ]; then exit 0; else exit 1; fi;',
                                       get_prereq_command='touch #{file}')],
                    executor=dict(command='cat #{file}', cleanup_command='rm #{file}', name='sh', elevation_required=False))

        def parts(value, way=()):
            for key, inner in value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ():
                yield (*way, key)
                yield from parts(inner, (*way, key))

        optional = [way for way in parts(test) if not isinstance(way[-1], int) and way[-1] not in needed]
        assert len(optional) >= 12
        for *way, last in optional:
            for empty in (None, ''):
                changed = copy.deepcopy(test)
                inner = changed
                for key in way:
                    inner = inner[key]
                inner[last] = empty
                assert await atomic_svc._save_ability(atomic_entries, changed) is True, (*way, last)

    @pytest.mark.asyncio
    async def test_save_ability_manual_skipped(self, atomic_svc, atomic_entries, atomic_test_manual):
        atomic_svc.technique_to_tactics = defaultdict(list, {'T1016': ['discovery']})
        result = await atomic_svc._save_ability(atomic_entries, atomic_test_manual)
        assert result is False

    @pytest.mark.asyncio
    async def test_save_ability_multiple_tactics(self, atomic_svc, atomic_entries, tmp_path):
        atomic_svc.data_dir = str(tmp_path / 'data')
        atomic_svc.payloads_dir = str(tmp_path / 'payloads')
        os.makedirs(atomic_svc.payloads_dir, exist_ok=True)
        atomic_svc.technique_to_tactics = defaultdict(list, {
            'T1016': ['discovery', 'collection']
        })
        atomic_svc.repo_dir = str(tmp_path / 'repo')

        test = {
            'name': 'Multi-tactic Test',
            'description': 'A test with multiple tactics',
            'supported_platforms': ['linux'],
            'input_arguments': {},
            'executor': {
                'command': 'whoami',
                'name': 'sh'
            }
        }
        result = await atomic_svc._save_ability(atomic_entries, test)
        assert result is True
        ability_dir = os.path.join(atomic_svc.data_dir, 'abilities', 'multiple')
        assert os.path.isdir(ability_dir)

    @pytest.mark.asyncio
    async def test_save_ability_unknown_technique(self, atomic_svc, tmp_path):
        atomic_svc.data_dir = str(tmp_path / 'data')
        atomic_svc.payloads_dir = str(tmp_path / 'payloads')
        os.makedirs(atomic_svc.payloads_dir, exist_ok=True)
        atomic_svc.technique_to_tactics = defaultdict(list)
        atomic_svc.repo_dir = str(tmp_path / 'repo')

        entries = {'attack_technique': 'T9999', 'display_name': 'Unknown'}
        test = {
            'name': 'Unknown Tech',
            'description': 'Test for unknown technique',
            'supported_platforms': ['linux'],
            'input_arguments': {},
            'executor': {
                'command': 'echo test',
                'name': 'sh'
            }
        }
        result = await atomic_svc._save_ability(entries, test)
        assert result is True
        ability_dir = os.path.join(atomic_svc.data_dir, 'abilities', 'redcanary-unknown')
        assert os.path.isdir(ability_dir)

    @pytest.mark.asyncio
    async def test_save_ability_psh_has_parsers(self, atomic_svc, atomic_entries, tmp_path):
        atomic_svc.data_dir = str(tmp_path / 'data')
        atomic_svc.payloads_dir = str(tmp_path / 'payloads')
        os.makedirs(atomic_svc.payloads_dir, exist_ok=True)
        atomic_svc.technique_to_tactics = defaultdict(list, {'T1016': ['discovery']})
        atomic_svc.repo_dir = str(tmp_path / 'repo')

        test = {
            'name': 'PSH Test',
            'description': 'PowerShell test',
            'supported_platforms': ['windows'],
            'input_arguments': {},
            'executor': {
                'command': 'Get-Process',
                'name': 'powershell'
            }
        }
        result = await atomic_svc._save_ability(atomic_entries, test)
        assert result is True

        import yaml
        ability_dir = os.path.join(atomic_svc.data_dir, 'abilities', 'discovery')
        files = os.listdir(ability_dir)
        with open(os.path.join(ability_dir, files[0]), 'r') as f:
            data = yaml.safe_load(f)
        assert 'parsers' in data[0]['platforms']['windows']['psh']


# ============================================================================
# populate_data_directory
# ============================================================================

class TestPopulateDataDirectory:
    @pytest.mark.asyncio
    async def test_populate_calls_techniques_if_empty(self, atomic_svc):
        with patch.object(atomic_svc, '_populate_dict_techniques_tactics', new_callable=AsyncMock) as mock_pop, \
             patch('glob.iglob', return_value=[]):
            await atomic_svc.populate_data_directory()
            mock_pop.assert_called_once()

    @pytest.mark.asyncio
    async def test_populate_skips_techniques_if_filled(self, atomic_svc):
        atomic_svc.technique_to_tactics = {'T1016': ['discovery']}
        with patch.object(atomic_svc, '_populate_dict_techniques_tactics', new_callable=AsyncMock) as mock_pop, \
             patch('glob.iglob', return_value=[]):
            await atomic_svc.populate_data_directory()
            mock_pop.assert_not_called()


# ============================================================================
# prereq_formater
# ============================================================================

# Where the shells of n prereqs stand in a command. After a failed installation cmd stops, the others go on: as for the lines of a command.
FORM = dict(
    cmd=lambda n: ''.join(f'({2 * i} || {2 * i + 1}) && ' for i in range(n)) + 'the_command',
    psh=lambda n: ''.join(f'{2 * i}; if ($LASTEXITCODE -ne 0) {{ {2 * i + 1} }}; ' for i in range(n)) + 'the_command',
    sh=lambda n: ''.join(f'{2 * i} || {2 * i + 1}; ' for i in range(n)) + 'the_command')


def shells_of(command, executor):
    """Read a command as its executor does -> the command with a number for each shell that it starts, and the name and the text of
    each of these shells."""
    shells = []

    def number(line):
        name = next((name for name, start in OWN_SHELL.items() if line.startswith(start + ' ')), None)
        if not name:
            return line
        text = line[len(OWN_SHELL[name]) + 1:]
        if executor == 'sh':
            text, = shlex.split(text)
        elif name == 'cmd':
            text = text[1:-1] if text.startswith('"') else text  # as "cmd /?" says
        else:
            text, = windows_arguments(text)
        shells.append((name, text.rstrip()))
        return str(len(shells) - 1)

    if executor == 'cmd':
        form = ''.join(number(part.strip()).join(re.match(r'(\s*).*?(\s*)$', part, re.DOTALL).groups()) for part in split_by_cmd(command))
    elif executor == 'psh':
        quote = '[\'\u2018\u2019\u201a\u201b]'
        starts = '|'.join(re.escape(start) for start in OWN_SHELL.values())
        form = re.sub(f'({starts}) {quote}((?:{quote}{{2}}|(?!{quote}).)*){quote}',
                      lambda m: number(f'{m[1]} {quoted_by_powershell(re.sub(f"({quote}){quote}", lambda q: q[1], m[2]))}'), command)
    else:
        starts = '|'.join(re.escape(start) for start in OWN_SHELL.values())
        form = re.sub(f'({starts}) ' + r"""((?:'[^']*'|"[^"]*"|[^\s;|&'"])+)""", lambda m: number(m[0]), command)
    return form, shells


def split_by_cmd(line):
    """The commands in a line of cmd, and the signs between them. Every quote starts or ends a quoted part; outside of those a ^ takes
    the meaning from the next sign."""
    parts, quoted, signs = [''], False, iter(line)
    for sign in signs:
        quoted ^= sign == '"'
        if sign == '^' and not quoted:
            parts[-1] += next(signs, '')
        elif sign in '&|<>()' and not quoted:
            parts += [sign, '']
        else:
            parts[-1] += sign
    return parts


def quoted_by_powershell(argument):
    """What Windows PowerShell writes for an argument of a program: quotes around it if it has a space outside of quotes, nothing else."""
    outside = re.sub(r'(?<!\\)".*?((?<!\\)"|$)', '', argument)
    return f'"{argument}"' if re.search(r'\s', outside) else argument


def windows_arguments(line):
    """The arguments that a Windows program reads from its command line (the rules of CommandLineToArgvW)."""
    arguments, argument, quoted = [], '', False
    for slashes, sign in re.findall(r'(\\*)([^\\]|$)', line, re.DOTALL):
        if sign == '"':
            argument += '\\' * (len(slashes) // 2) + '"' * (len(slashes) % 2)
            quoted ^= not len(slashes) % 2
        elif quoted or not (sign == '' or sign.isspace()):
            argument += slashes + sign
        else:
            arguments, argument = arguments + [argument + slashes], ''
    return [argument for argument in arguments if argument]


class TestPrereqFormater:
    LINKED = [(executor, shell) for executor, shells in LINKS.items() for shell in shells]
    CHECK, INSTALL = 'exit 1', 'install_it'

    @pytest.mark.parametrize('executor, shell', LINKED)
    async def test_a_prereq_is_installed_only_if_its_check_fails(self, atomic_svc, executor, shell):
        """The check and the installation run in shells of their own, before the command."""
        command = await atomic_svc._prereq_formater(self.CHECK, self.INSTALL, shell, executor, 'the_command')
        assert shells_of(command, executor) == (FORM[executor](1), [(shell, self.CHECK), (shell, self.INSTALL)])

    @pytest.mark.parametrize('executor, shell', LINKED)
    @pytest.mark.parametrize('text', [
        'say "two words"', 'say "C:\\a dir\\"', '"C:\\a dir\\a.exe" "b c"', 'say C:\\dir\\', 'say \\\\server\\"a share"', 'say "odd', 'odd" & say "x',
        'a & b && c | d || e', '(a) > b 2>&1 < c ^ d', '"a & b" & (c "d | e")', "say 'one' \u2019two\u2019 it's", 'say `"tick`" $HOME $(x) \\"y\\"',
        'say "a ^b < c > d | e & (f) ^" g', 'say !x! #{open} # {}', 'oneword'
    ])
    async def test_a_shell_gets_its_text_whole(self, atomic_svc, executor, shell, text):
        """Quotes, backslashes and signs of the text mean the same as in a file of that shell."""
        check, install = f'exit 1 {text}', f'{text} install'
        command = await atomic_svc._prereq_formater(check, install, shell, executor, 'the_command')
        assert shells_of(command, executor) == (FORM[executor](1), [(shell, check), (shell, install)])

    @pytest.mark.parametrize('name, prereq_name', [
        (name, prereq_name) for name, prereq_name in itertools.product(EXECUTORS, EXECUTORS)
        if (prereq_name if prereq_name in OWN_SHELL else EXECUTORS[prereq_name]) in LINKS[EXECUTORS[name]]
    ])
    async def test_each_part_of_a_test_is_read_as_its_shell_does(self, atomic_svc, name, prereq_name):
        """The command and the cleanup have the lines and comments of the executor, the prereqs those of their own shell."""
        shell, executor = prereq_name if prereq_name in OWN_SHELL else EXECUTORS[prereq_name], EXECUTORS[name]
        sign = {part: ('rem', ' && ') if part == 'cmd' else ('#', '; ') for part in (executor, shell)}
        check, install, command, cleanup = [f'{sign[part][0]} a note\n{text} 1\n{text} 2' for part, text in (
            (shell, 'EXIT'), (shell, 'get'), (executor, 'the_command'), (executor, 'clean'))]
        test = dict(name='test', dependency_executor_name=prereq_name, executor=dict(name=name, command=command, cleanup_command=cleanup),
                    dependencies=[dict(prereq_command=check, get_prereq_command=install)])
        command, cleanup, _ = await atomic_svc._prepare_executor(test, 'windows', executor)
        assert cleanup == sign[executor][1].join(['clean 1', 'clean 2'])
        assert shells_of(command, executor) == (FORM[executor](1) + sign[executor][1].join([' 1', 'the_command 2']),
                                                [(shell, sign[shell][1].join([f'{text} 1', f'{text} 2'])) for text in ('EXIT', 'get')])

    async def test_each_pair_of_executors_has_its_prereq_or_a_warning(self, atomic_svc, caplog):
        """A test can name any executor for its command, and any other or none for its prereqs."""
        with_prereq, silent = [], []
        for name, prereq_name in itertools.product(EXECUTORS, (None, *EXECUTORS)):
            test = dict(name='test', dependency_executor_name=prereq_name, executor=dict(name=name, command='the_command'),
                        dependencies=[dict(prereq_command=self.CHECK, get_prereq_command=self.INSTALL)])
            caplog.clear()
            command, _, _ = await atomic_svc._prepare_executor(test, 'unknown', EXECUTORS[name])
            assert command.endswith('the_command')
            if self.INSTALL in command:
                with_prereq.append((name, prereq_name))
            elif not caplog.records:
                silent.append((name, prereq_name))
        assert len(with_prereq) >= 12
        assert silent == []

    @pytest.mark.parametrize('name', [name for name, executor in EXECUTORS.items() if executor == 'sh'])
    async def test_prereqs_and_command_run_in_sh(self, atomic_svc, tmp_path, name):
        """Missing prereqs are installed in their order and in the shell that the test names. Whatever one of them does, the next one
        and the command run, and in the folder of the agent."""
        if not shutil.which(name):
            pytest.skip(f'{name} is not installed')
        installs = ['cd /\necho "it\'s $0"\nexit 3', 'echo not needed | cat', 'no_such_program_here', 'echo last | cat']
        checks = ['cd /\nexit 1', 'if [ -d . ]; then exit 0; else exit 1; fi;', 'exit 1', 'test -f missing || exit 1']
        test = dict(name='test', executor=dict(name='sh', command='pwd\necho done'), dependency_executor_name=name,
                    dependencies=[dict(prereq_command=c, get_prereq_command=i) for c, i in zip(checks, installs)])
        command, _, _ = await atomic_svc._prepare_executor(test, 'linux', 'sh')
        ran = subprocess.run(['sh', '-c', command], cwd=tmp_path, capture_output=True, text=True)
        assert (ran.stdout.splitlines(), ran.returncode) == ([f"it's {name}", 'last', os.path.realpath(tmp_path), 'done'], 0)

    async def test_a_command_has_the_payloads_of_its_prereqs(self, atomic_svc, tmp_path, monkeypatch):
        """A file of the repository is a payload wherever a test names it, and it is listed once."""
        atomic_svc.repo_dir = str(tmp_path)
        monkeypatch.setattr(atomic_svc, '_handle_attachment', os.path.basename)
        (tmp_path / 'atomics' / 'T1').mkdir(parents=True)
        for file in 'abcde':
            (tmp_path / 'atomics' / 'T1' / file).touch()
        test = dict(name='test', executor=dict(name='sh', command='cat $PathToAtomicsFolder/T1/a', cleanup_command='rm $PathToAtomicsFolder/T1/d'),
                    dependencies=[dict(prereq_command='test -f $PathToAtomicsFolder/T1/b || exit 1', get_prereq_command='cp $PathToAtomicsFolder/T1/b x'),
                                  dict(prereq_command='sh $PathToAtomicsFolder/T1/e || exit 1', get_prereq_command='install_it'),
                                  dict(prereq_command='test -f $PathToAtomicsFolder/T1/c || exit 1', get_prereq_command='echo "only a person can"')])
        command, cleanup, payloads = await atomic_svc._prepare_executor(test, 'linux', 'sh')
        assert 'PathToAtomicsFolder' not in command + cleanup
        assert sorted(payloads) == ['a', 'b', 'd', 'e']

    @pytest.mark.parametrize('executor, shell', [(executor, shell) for executor, shell in LINKED if shell != 'psh'])
    async def test_a_program_in_quotes_can_be_an_installation(self, atomic_svc, executor, shell):
        install = '"C:\\a dir (x86)\\a.exe"'
        command = await atomic_svc._prereq_formater(self.CHECK, install, shell, executor, 'the_command')
        assert shells_of(command, executor) == (FORM[executor](1), [(shell, self.CHECK), (shell, install)])

    async def test_a_prereq_that_is_left_out_has_no_payloads(self, atomic_svc, tmp_path, monkeypatch):
        """This also goes for a prereq whose shell cannot be started from the command."""
        atomic_svc.repo_dir = str(tmp_path)
        monkeypatch.setattr(atomic_svc, '_handle_attachment', os.path.basename)
        (tmp_path / 'atomics' / 'T1').mkdir(parents=True)
        (tmp_path / 'atomics' / 'T1' / 'a').touch()
        for name, prereq_name in itertools.product(EXECUTORS, EXECUTORS):
            test = dict(name='test', dependency_executor_name=prereq_name, executor=dict(name=name, command='the_command'),
                        dependencies=[dict(prereq_command=self.CHECK, get_prereq_command='get $PathToAtomicsFolder/T1/a')])
            command, _, payloads = await atomic_svc._prepare_executor(test, 'linux', EXECUTORS[name])
            assert payloads == ([] if command == 'the_command' else ['a']), (name, prereq_name)

    @pytest.mark.parametrize('executor, shell', LINKED)
    async def test_an_installation_that_only_prints_a_text_is_left_out(self, atomic_svc, executor, shell):
        """So is one whose check has no exit. Every other one is kept, also if it starts with a text."""
        messages = dict(
            psh=['Write-Host "install a; b > c"', 'write-host Join it, please; ', 'Write-Output \'x\'', '"Join it"', "Write-Host Prereq's are missing"],
            cmd=["echo Sorry, can't connect to it, check: network, firewall", 'ECHO Run "a -b \'c\'" to do it', 'echo "a & b"'])
        installs = dict(
            psh=['Write-Host Loading; Invoke-It "x"', '"a" > x', '"a" | Set-Content x', '& "C:\\a b.exe"', 'write-host (Install-It)', 'Write-Hosts x', 'exit-it x'],
            cmd=['"C:\\a b\\c.exe"', "echo can't wait && install 'x'", 'echo a & install', 'echo a >> x'],
            sh=['"./a b"', 'echo "a"; install', 'echo a | tee x', "echo '#!/bin/sh' > x; echo 'b' >> x", 'echo "a" && install', 'echo a > "b c"'])
        for message in ['', 'exit 1', 'echo ""', 'echo a text', 'echo "please write a > b"', 'echo a && echo b', *messages.get(shell, ['echo "a"; exit 1; ', "echo 'a; `b`'"])]:
            with pytest.raises(ExtractionError):
                await atomic_svc._prereq_formater(self.CHECK, message, shell, executor, 'the_command')
        with pytest.raises(ExtractionError):
            await atomic_svc._prereq_formater('a check without an end', self.INSTALL, shell, executor, 'the_command')
        for install in ['echo "a text" > x.txt', *installs.get(shell, installs['sh'])]:
            command = await atomic_svc._prereq_formater(self.CHECK, install, shell, executor, 'the_command')
            assert shells_of(command, executor) == (FORM[executor](1), [(shell, self.CHECK), (shell, install)])

    @pytest.mark.asyncio
    async def test_raises_on_echo_prereq(self, atomic_svc):
        with pytest.raises(ExtractionError):
            await atomic_svc._prereq_formater(
                prereq_test='echo "check manually"',
                prereq='echo "Run this manually"',
                prereq_type='sh',
                exec_type='sh',
                ability_command='cmd'
            )

    @pytest.mark.asyncio
    async def test_raises_on_sorry_prereq(self, atomic_svc):
        with pytest.raises(ExtractionError):
            await atomic_svc._prereq_formater(
                prereq_test='echo check',
                prereq='echo Sorry, cannot automate',
                prereq_type='sh',
                exec_type='sh',
                ability_command='cmd'
            )

    @pytest.mark.asyncio
    async def test_unknown_prereq_type_returns_ability(self, atomic_svc):
        result = await atomic_svc._prereq_formater(
            prereq_test='if test; exit 1',
            prereq='install_thing',
            prereq_type='unknown',
            exec_type='sh',
            ability_command='my_command'
        )
        assert result == 'my_command'
