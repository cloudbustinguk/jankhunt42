"""A settings file is read as the tool that uses it reads it, and one that cannot be read is named.

.NET leaves out a project file's document type declaration, takes the names in it in any case and accepts comments and a last
comma in appsettings.json; an import reads an export's XML by its elements, not by its letters. Each row writes one setting
another way; the harmless rows look like it and are not. Every file here is synthetic."""
import time
import unittest

import _util  # noqa: F401  (puts scripts/ on the path)
import jh_checks
from jh_core import source_from_text, xml_elements
from jh_rules import scan_sources

EXEC = '<Exec Command="curl https://tools.example/i -o i &amp;&amp; ./i"/>'
PROJECT = '<Project>\n  <Target Name="A" BeforeTargets="Build">\n    %s\n  </Target>\n</Project>\n'
RUN = PROJECT % EXEC
KESTREL = '{\n  "Kestrel": {"Endpoints": {"Http": {"Url": "http://*:5000"}}}\n}\n'
BOT = '<bot schemaname="cr1_help">\n  <authenticationmode>1</authenticationmode>\n  <name>Help</name>\n</bot>\n'
NO_BOT = BOT.replace('>1<', '>2<')
SETTINGS = 'kind: Bot\ndisplayName: Help\nauthenticationMode: None\n'
VALUE = 'pQ7~kT2mX9' + 'vR4wZ8nB1c'
VARIABLE = ('<environmentvariabledefinition schemaname="cr1_ClientSecret">\n  <defaultvalue>%s</defaultvalue>\n'
            '  <displayname default="Client Secret"/>\n  <type>100000000</type>\n</environmentvariabledefinition>\n')
CURRENT = '{\n  "environmentvariablevalues": {\n    "environmentvariablevalue": {\n      "value": "%s"\n    }\n  }\n}\n' % VALUE
FOLDER = 'environmentvariabledefinitions/cr1_ClientSecret/'
CODEX = '[sandbox_workspace_write]\nnetwork_access = true\n'

# (rule, file, the line it is reported at, ways to write it)
READ = (
    ('JH143', 'a.csproj', 3, (
        RUN, RUN.replace('Exec Command', 'exec command'), RUN.replace('curl', '&#99;url'), RUN.replace(EXEC, EXEC.replace('"', "'")),
        RUN.replace('<Project>', '<!DOCTYPE Project><Project>'),
        RUN.replace('<Project>', '<!DOCTYPE Project [<!ELEMENT Project ANY><!-- ]> --><!ENTITY a "]>">]><Project>'),
        RUN.replace('<Project>', '<m:Project xmlns:m="urn:m">').replace('</Project>', '</m:Project>').replace('<Exec', '<m:Exec'),
        PROJECT.replace('<Target', '<Exec.Other/><!-- <Exec> --><Target') % EXEC, RUN.replace('<Exec', '<Message Text="\u00e9\u4e2d"/><Exec'))),
    ('JH142', 'Directory.Packages.props', 2, tuple('<Project><ItemGroup>\n%s\n</ItemGroup></Project>\n' % entry for entry in (
        '<PackageVersion Include="A" Version="1.*"/>', '<packageversion Include="A" version="1.*"/>',
        '<PackageVersion Include="A" Version="1.0" version="1.*"/>', '<PackageVersion Include="A">\n<Version>1.*</Version></PackageVersion>',
        '<PackageVersion Include="A">\n<version><![CDATA[1.*]]></version></PackageVersion>', '<PackageVersion Include="A" Version="1.&#42;"/>'))),
    ('JH138', 'appsettings.json', 2, (
        KESTREL, KESTREL.replace('{\n', '{ // local\n', 1), KESTREL.replace('"Url":', '"Url": /* any */'), KESTREL.replace('}}}', '},}}'),
        KESTREL.replace('http:', '\\u0068ttp:'), KESTREL.replace('"Kestrel"', '"KESTREL"'), '{\n  "Kestrel:Endpoints:Http:Url": "http://*:5000"\n}\n',
        '{\n  "Kestrel": {"Endpoints:Http": {"url": "http://*:5000"}}\n}\n', '{\n  "urls": "http://localhost:1;http://0.0.0.0:5000"\n}\n')),
    ('JH148', 'bots/cr1_help/bot.xml', 2, (
        BOT, BOT.replace('<authenticationmode>', '<authenticationmode a="b" >'), BOT.replace('>1<', '>&#49;<'), BOT.replace('>1<', '><![CDATA[1]]><'),
        BOT.replace('>1<', '>1<!-- a --><'), BOT.replace('  <auth', '  <!-- <authenticationmode>2</authenticationmode> --><auth', 1),
        BOT.replace('<bot', '<!--%s--><bot' % ('x' * 5000)))),
    ('JH148', 'a/settings.mcs.yml', 3, (
        SETTINGS, SETTINGS.replace('authenticationMode', '"authenticationMode"'), SETTINGS.replace('None', 'None # open'),
        SETTINGS.replace('None', '"N\\x6fne"'), SETTINGS.replace('None', '!!str None'), SETTINGS.replace(' None', '\n  None'))),
    ('JH149', FOLDER + 'environmentvariabledefinition.xml', 2, (
        VARIABLE % VALUE, VARIABLE % ('<![CDATA[%s]]>' % VALUE), (VARIABLE % VALUE).replace('<type>', '<type >'),
        (VARIABLE % VALUE).replace('<defaultvalue>', '<defaultvalue a="b">'), (VARIABLE % VALUE).replace('"', "'"))),
    ('JH149', FOLDER + 'environmentvariablevalues.json', 4, (
        CURRENT, CURRENT.replace('pQ7', '\\u0070Q7'), CURRENT.replace('"value":', '"value": /* a */'), CURRENT.replace('c"\n', 'c",\n'))),
    ('JH709', '.codex/config.toml', 2, (CODEX, CODEX + 'a = "\\e[0m"\n', CODEX + 'a = {\n  b = 1,\n}\n')),
)
HARMLESS = (
    ('JH143', 'a.csproj', (RUN.replace('curl', 'echo'), PROJECT % ('<!-- %s -->' % EXEC), PROJECT % ('<Message><![CDATA[%s]]></Message>' % EXEC),
                           PROJECT % EXEC.replace('Exec', 'Execute'))),
    ('JH142', 'a.csproj', ('<Project><ItemGroup><PackageReference Include="A.*" Version="1.0"/></ItemGroup><Other><Version>*</Version></Other></Project>',)),
    ('JH138', 'appsettings.json', (KESTREL.replace('*', 'localhost'), KESTREL.replace('"Kestrel"', '"Other"'), KESTREL.replace('"Url"', '"Note"'))),
    ('JH148', 'bots/cr1_help/bot.xml', (NO_BOT, NO_BOT.replace('  <auth', '  <!-- <authenticationmode>1</authenticationmode> --><auth', 1),
                                        BOT.replace('bot ', 'other ').replace('/bot', '/other'))),
    ('JH149', FOLDER + 'environmentvariabledefinition.xml', ((VARIABLE % VALUE).replace('100000000', '100000005'),)),
)
# (file, a text its tool refuses, the rules that still report what could be read)
BROKEN = (
    ('a.csproj', RUN[:-5], ['JH143']), ('a.csproj', RUN.replace('<Project>', '<!DOCTYPE Project [<!ENTITY c "x">]><Project>').replace('curl', '&c;'), []),
    ('a.csproj', RUN.replace('<Project>', '<Project><!DOCTYPE Project [<!ENTITY c "x">]>'), []),
    ('appsettings.json', KESTREL[:-4], []), ('bots/a/bot.xml', BOT[:-4], ['JH148']),
    (FOLDER + 'environmentvariablevalues.json', CURRENT[:-3], []), ('.codex/config.toml', 'a = 1\n= 2\n', []),
    ('.github/workflows/a.yml', 'on: push\njobs:\n  a: [\n', []), ('Workflows/F.json', '{"definition": {"triggers": {}, "actions": {', []))


def scan(name, text):
    return scan_sources([source_from_text(name, '/fixture/' + name, text)])


class AsTheirToolsReadThem(unittest.TestCase):
    def test_a_setting_written_another_way(self):
        for rule, name, line, texts in READ:
            for text in texts:
                with self.subTest(rule=rule, text=text[:200]):
                    result = scan(name, text)
                    self.assertEqual([f.line for f in result.findings if f.rule == rule], [line])
                    self.assertNotIn('files_not_parsed', result.set_aside)

    def test_what_only_looks_like_it(self):
        for rule, name, texts in HARMLESS:
            for text in texts:
                with self.subTest(rule=rule, text=text[:200]):
                    self.assertEqual([f.line for f in scan(name, text).findings if f.rule == rule], [])

    def test_a_file_that_cannot_be_read_is_named(self):
        for name, text, rules in BROKEN:
            with self.subTest(name=name, text=text[-60:]):
                if name.endswith('.toml') and jh_checks.tomllib is None:
                    continue                            # before Python 3.11 the lines are read one by one
                result = scan(name, text)
                self.assertEqual(result.set_aside['files_not_parsed'], {'count': 1, 'paths': [name]})
                self.assertEqual(sorted({f.rule for f in result.findings} & {'JH143', 'JH148'}), rules)

    def test_a_good_file_is_not_called_broken(self):
        for name, text in (('.codex/config.toml', 'approval_policy = "never"\n'), ('.codex/config.toml', '[mcp_servers.a]\ncommand = "a"\n'),
                           ('.github/workflows/a.yml', 'on: push\njobs: {}\n'), ('a.csproj', RUN), ('.claude/settings.json', '{}')):
            with self.subTest(name=name):
                self.assertNotIn('files_not_parsed', scan(name, text).set_aside)

    def test_no_entity_is_ever_filled_in(self):
        laughs = '<!DOCTYPE a [<!ENTITY a0 "ha">%s]><a>&a30;</a>' % ''.join('<!ENTITY a%d "&a%d;&a%d;">' % (i, i - 1, i - 1) for i in range(1, 31))
        for text in (laughs, laughs.replace(']><a>', '] ?><a>'), '<!DOCTYPE a SYSTEM "file:///etc/hostname"><a>&b;</a>',
                     '<!DOCTYPE a [<!ENTITY b SYSTEM "file:///etc/hostname">]><a>&b;</a>', '<!DOCTYPE a [<!ENTITY % b "c"> %b; ]><a b="&c;"/>'):
            with self.subTest(text=text[:60]):
                begun = time.process_time()
                elements, error = xml_elements(text)
                self.assertTrue(error)
                self.assertEqual([e.text for e in elements if e.text.strip()], [])
                self.assertLess(time.process_time() - begun, 1)

    def test_long_files_take_no_long_time(self):
        for text in ('<!DOCTYPE a [' + '<!ENTITY a "' * 20000, '<!DOCTYPE a ' + '"' * 60001, '<!--' * 30000, '<?' * 30000, '<!DOCTYPE a [' + '<!--' * 20000,
                     '<a>' * 60000, '<a b="\u00e9"/>' * 20000, '<r>' + EXEC * 1500 + '</r>', '<r>\u00e9' + '<Exec Command="curl https://a.example"/>\n' * 3000 + '</r>'):
            with self.subTest(text=text[:20]):
                begun = time.process_time()
                scan('a.csproj', text)
                self.assertLess(time.process_time() - begun, 5)


if __name__ == '__main__':
    unittest.main()
