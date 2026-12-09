"""JH104 in C, C++ and Dart (jh_rules.SQL_VALUE_ONLY_LANGS): a value put into SQL text is reported where it stands
as a value (inside the SQL's quotes, after a comparison, LIKE, LIMIT or OFFSET, in an IN or VALUES list), not as a
table or column name or a whole clause; a number written as text is not a value an attacker can shape. A C or C++
file that defines test cases is test code wherever it sits."""
import unittest

import _util  # noqa: F401  (puts scripts/ on the path)
from jh_core import source_from_text
from jh_rules import ScanOptions, scan_sources


def found(name, text):
    sf = source_from_text(name, "/fixture/" + name, text)
    return [(f.line, f.severity) for f in scan_sources([sf], ScanOptions(rule_ids={"JH104"})).findings
            if f.rule == "JH104"]


def cpp(body):
    return "void Store::run(Db& db, const std::string& name, const std::string& ids, int id) {\n" + body + "\n}\n"


def dart(body):
    return "Future<void> run(String name, int id) async {\n" + body + "\n}\n"


class ValueStillReported(unittest.TestCase):
    def test_cpp_values(self):
        for body in (
                '  db.exec("SELECT * FROM users WHERE name = \'" + name + "\'");',
                '  db.exec("DELETE FROM users WHERE id = " + name);',
                '  db.exec("SELECT * FROM users WHERE name LIKE \'%" + name + "%\'");',
                '  db.exec("SELECT * FROM users WHERE id IN (" + ids + ")");',
                '  db.exec("INSERT INTO users (id, name) VALUES (1, \'" + name + "\')");',
                '  db.exec("INSERT INTO users (id, name) VALUES (1, " + name + ")");',
                '  db.exec("SELECT * FROM users LIMIT " + name);',
                '  return "SELECT * FROM users WHERE name = \'" + name + "\'";',
                # over two lines: the quoted value is on the second
                '  db.exec("SELECT COUNT(*) FROM items WHERE " + clause +\n          " AND name = \'" + name + "\'");',
        ):
            with self.subTest(body=body):
                self.assertEqual([s for _, s in found("src/store.cpp", cpp(body))], ["major"])

    def test_header_read_as_c_holds_cpp(self):
        self.assertEqual(found("src/store.h", cpp('  db.exec("SELECT * FROM users WHERE name = \'" + name + "\'");')),
                         [(2, "major")])

    def test_dart_values(self):
        for body in (
                "  await db.customStatement('DELETE FROM users WHERE name = \\'${name}\\'');",
                '  await db.customStatement("DELETE FROM users WHERE name = \'${name}\'");',
                "  await db.customStatement('DELETE FROM users WHERE id = ${id.toString()}');",
                "  await db.customStatement('SELECT * FROM users WHERE name = ' + name);",
                "  await db.customStatement('DELETE FROM users WHERE name = \\'$name\\' ${suffix}');",
        ):
            with self.subTest(body=body):
                self.assertEqual([s for _, s in found("lib/store.dart", dart(body))], ["major"])

    def test_other_languages_unchanged(self):
        # a table name put in by Python is still reported: only C, C++ and Dart read the position
        self.assertTrue(found("app/db.py", "def count(cur, table):\n    cur.execute(\"SELECT COUNT(*) FROM \" + table)\n"))


class NotAValue(unittest.TestCase):
    def test_cpp_names_and_clauses(self):
        for body in (
                '  db.exec("SELECT COUNT(*) FROM [" + name + "]");',
                '  db.exec("SELECT COUNT(*) FROM `" + name + "` WHERE id = 1");',
                '  db.exec("SELECT COUNT(*) FROM " + name);',
                '  return "SELECT COUNT(*) FROM " + name;',
                # std::string("'a'") is string text, not a value: only the clause after AND is put in
                '  db.exec("SELECT * FROM items WHERE kind = " + std::string("\'a\'") + " AND " + name);',
                '  db.exec("DELETE FROM items WHERE " + name);',
                '  db.exec("SELECT * FROM items ORDER BY " + name);',
                '  db.exec("SELECT * FROM items WHERE id IN (SELECT id FROM " + name + ")");',
                '  db.exec("SELECT COUNT(*) FROM items" + name + " LIMIT ? OFFSET ?");',
                '  std::string sql = "SELECT a FROM items" + name +\n      " ORDER BY a LIMIT ? OFFSET ?";',
                # over two lines: the clause is on the second
                '  db.exec("SELECT COUNT(*) FROM items WHERE kind = \'a\' AND " +\n          name);',
        ):
            with self.subTest(body=body):
                self.assertEqual(found("src/store.cpp", cpp(body)), [])

    def test_header_read_as_c(self):
        self.assertEqual(found("src/store.h", cpp('  db.exec("SELECT COUNT(*) FROM [" + name + "]");')), [])

    def test_number_written_as_text(self):
        for body in (
                '  db.exec("DELETE FROM items WHERE id = " + std::to_string(id));',
                '  db.exec("DELETE FROM items WHERE id = " + std::to_string(id + 1) + " AND live = 1");',
                '  db.exec("DELETE FROM items WHERE id = " + QString::number(id));',
                '  db.exec("SELECT COUNT(*) FROM [" + name + "] WHERE [tag] = " + std::to_string(id));',
        ):
            with self.subTest(body=body):
                self.assertEqual(found("src/store.cpp", cpp(body)), [])

    def test_text_from_a_number_is_not_always_a_number(self):
        for body in (
                '  db.exec("DELETE FROM items WHERE id = " + std::to_string(id).append(name));',
                '  db.exec("DELETE FROM items WHERE id = " + to_string(id));',      # not the standard library's
        ):
            with self.subTest(body=body):
                self.assertEqual(len(found("src/store.cpp", cpp(body))), 1)

    def test_dart_names_and_prose(self):
        for body in (
                "  await db.customStatement('DELETE FROM ${table.actualTableName} WHERE id = ?', [id]);",
                "  await db.customSelect('SELECT id FROM ${table.actualTableName} '\n      'WHERE company_id = ?1');",
                "  log('delete from $name to $id / ${ids.length}');",
                "  where.add('EXISTS (SELECT 1 FROM keys k WHERE ${codeWhere.join(' AND ')})');",
        ):
            with self.subTest(body=body):
                self.assertEqual(found("lib/store.dart", dart(body)), [])


class NotReadHere(unittest.TestCase):
    def test_a_raw_string_is_left_to_the_general_reading(self):
        self.assertEqual(len(found("src/store.cpp", cpp('  db.exec(R"(SELECT * FROM items WHERE id = )" + name);'))), 1)

    def test_a_long_expression_is_left_to_the_general_reading(self):
        body = '  std::string sql = "SELECT COUNT(*) FROM " + name +\n' + '      " " +\n' * 9 + '      "x";'
        self.assertEqual(len(found("src/store.cpp", cpp(body))), 1)


class CppTestFiles(unittest.TestCase):
    QUERY = '  db.exec("SELECT * FROM users WHERE name = \'" + name + "\'");'

    def test_a_file_defining_test_cases_is_test_code(self):
        for head in ('TEST_CASE("finds a user", "[store]")\n{\n', "TEST_F(StoreTest, FindsAUser) {\n",
                     "BOOST_AUTO_TEST_CASE(finds_a_user)\n{\n"):
            with self.subTest(head=head):
                text = '#include "pch.h"\n\n' + head + "  std::string name = Fixture();\n" + self.QUERY + "\n}\n"
                self.assertEqual([s for _, s in found("src/StoreTests/Store.cpp", text)], ["minor"])

    def test_a_test_case_word_in_a_comment_is_not(self):
        text = "/*\nTEST_CASE(\"x\") lives elsewhere\n*/\n" + cpp(self.QUERY)
        self.assertEqual([s for _, s in found("src/store.cpp", text)], ["major"])


if __name__ == "__main__":
    unittest.main()
