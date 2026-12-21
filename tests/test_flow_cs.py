#!/usr/bin/env python3
"""The value-flow reading on C#: its sources, sinks, sanitisers, the shapes a value is carried through, and the
places code could hide.

Run with: python3 -I -B tests/test_flow_cs.py
Every case is a small invented file, read as data: nothing here compiles or runs C#. A line marked `//!` (or `/*!*/`)
is a place a sink is expected; the case names the worst verdict expected there (None: no sink there).
"""
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
sys.dont_write_bytecode = True

import jh_cslower  # noqa: E402
import jh_flow  # noqa: E402
import jh_ir  # noqa: E402
from jh_flow import analyse, analyse_cs  # noqa: E402

ORDER = {"request": 0, "unknown": 1, None: 1, "sanitised": 2, "bound": 3, "fixed": 4}
USINGS = """using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Dapper;
"""


def ctl(body, extra=""):
    """A file with an API controller holding `body` (and `extra` after the class)."""
    return USINGS + "namespace Quill.Web;\n[ApiController]\n[Route(\"api/[controller]\")]\n" \
        "public class GadgetController : ControllerBase\n{\n" + body + "\n}\n" + extra


def page(body, extra=""):
    return USINGS + "namespace Quill.Pages;\npublic class LedgerModel : PageModel\n{\n" + body + "\n}\n" + extra


def minimal(body, extra=""):
    return USINGS + "var builder = WebApplication.CreateBuilder(args);\nvar app = builder.Build();\n" + body + \
        "\napp.Run();\n" + extra


def marks(src):
    return [i + 1 for i, ln in enumerate(src.split("\n")) if "//!" in ln or "/*!*/" in ln]


def worst_at(result, line):
    vs = [s.verdict for s in result.sinks if s.line == line]
    if not vs:
        return "none"
    return sorted(vs, key=lambda v: ORDER.get(v, 1))[0]


CASES = []


def case(name, src, *expected):
    CASES.append((name, src, expected))


# ---- sources ----------------------------------------------------------------------------------------------
A = "    [HttpGet]\n    public void Get(%s)\n    {\n%s\n    }\n"
case("action_string_param", ctl(A % ("string q", "        var c = new SqlCommand(\"SELECT \" + q); //!")),
     "request")
case("action_int_param", ctl(A % ("int q", "        var c = new SqlCommand(\"SELECT \" + q); //!")), "sanitised")
case("action_long_param", ctl(A % ("long q", "        var c = new SqlCommand(\"SELECT \" + q); //!")),
     "sanitised")
case("action_guid_param", ctl(A % ("Guid q", "        var c = new SqlCommand(\"SELECT \" + q); //!")),
     "sanitised")
case("action_bool_param", ctl(A % ("bool q", "        var c = new SqlCommand(\"SELECT \" + q); //!")),
     "sanitised")
case("action_datetime_param", ctl(A % ("DateTime q", "        var c = new SqlCommand($\"SELECT '{q}'\"); //!")),
     "sanitised")
case("action_decimal_param", ctl(A % ("decimal q", "        var c = new SqlCommand(\"SELECT \" + q); //!")),
     "sanitised")
case("action_nullable_int_param", ctl(A % ("int? q", "        var c = new SqlCommand(\"SELECT \" + q); //!")),
     "sanitised")
case("action_enum_param", ctl(A % ("Shade q", "        var c = new SqlCommand(\"SELECT \" + q); //!"),
                              "public enum Shade { Pale, Dark }\n"), "sanitised")
case("action_from_query", ctl(A % ("[FromQuery] string q",
                                   "        var c = new SqlCommand(\"SELECT \" + q); //!")), "request")
case("action_from_header", ctl(A % ("[FromHeader(Name = \"X-Tag\")] string q",
                                    "        var c = new SqlCommand(\"SELECT \" + q); //!")), "request")
case("action_from_route", ctl(A % ("[FromRoute] string q",
                                   "        var c = new SqlCommand(\"SELECT \" + q); //!")), "request")
case("action_from_form", ctl(A % ("[FromForm] string q",
                                  "        var c = new SqlCommand(\"SELECT \" + q); //!")), "request")
case("action_from_body_member", ctl(A % ("[FromBody] Order o",
                                         "        var c = new SqlCommand(\"SELECT \" + o.Note); //!"),
                                    "public class Order { public string Note { get; set; } public int Id { get; "
                                    "set; } }\n"), "request")
case("action_from_body_int_member", ctl(A % ("[FromBody] Order o",
                                             "        var c = new SqlCommand(\"SELECT \" + o.Id); //!"),
                                        "public class Order { public string Note { get; set; } public int Id { get; "
                                        "set; } }\n"), "sanitised")
case("action_from_services_not_request",
     ctl(A % ("[FromServices] Settings cfg", "        var c = new SqlCommand(\"SELECT \" + cfg.Table); //!"),
         "public class Settings { public string Table { get; set; } = \"t\"; }\n"), "unknown")
case("private_method_not_action",
     ctl("    private void Helper(string q)\n    {\n        var c = new SqlCommand(\"SELECT \" + q); //!\n    }\n"),
     "unknown")
case("non_action_attribute",
     ctl("    [NonAction]\n    public void Helper(string q)\n    {\n"
         "        var c = new SqlCommand(\"SELECT \" + q); //!\n    }\n"), "unknown")
case("controller_by_base_class",
     USINGS + "public class PlainController : Controller\n{\n    public IActionResult Find(string q)\n    {\n"
     "        var c = new SqlCommand(\"SELECT \" + q); //!\n        return View();\n    }\n}\n", "request")
case("class_without_controller_role",
     USINGS + "public class Helper\n{\n    public void Find(string q)\n    {\n"
     "        var c = new SqlCommand(\"SELECT \" + q); //!\n    }\n}\n", "unknown")
case("page_onget_param",
     page("    public void OnGet(string q)\n    {\n        var c = new SqlCommand(\"SELECT \" + q); //!\n    }\n"),
     "request")
case("page_onpostasync_param",
     page("    public async Task OnPostAsync(string q)\n    {\n"
          "        var c = new SqlCommand(\"SELECT \" + q); //!\n        await Task.CompletedTask;\n    }\n"),
     "request")
case("page_bind_property",
     page("    [BindProperty]\n    public string Term { get; set; }\n    public void OnPost()\n    {\n"
          "        var c = new SqlCommand(\"SELECT \" + Term); //!\n    }\n"), "request")
case("page_bind_property_int",
     page("    [BindProperty]\n    public int Count { get; set; }\n    public void OnPost()\n    {\n"
          "        var c = new SqlCommand(\"SELECT \" + Count); //!\n    }\n"), "sanitised")
case("page_unbound_property",           # (a public setter: code in another file may set it)
     page("    public string Term { get; set; } = \"x\";\n    public void OnPost()\n    {\n"
          "        var c = new SqlCommand(\"SELECT \" + Term); //!\n    }\n"), "unknown")
case("page_unbound_property_private_setter",
     page("    public string Term { get; private set; } = \"x\";\n    public void OnPost()\n    {\n"
          "        var c = new SqlCommand(\"SELECT \" + Term); //!\n    }\n"), "fixed")
case("page_other_method_not_handler",
     page("    public void Rebuild(string q)\n    {\n        var c = new SqlCommand(\"SELECT \" + q); //!\n    }\n"),
     "unknown")
case("minimal_lambda_param",
     minimal("app.MapGet(\"/a\", (string q) =>\n{\n    var c = new SqlCommand(\"SELECT \" + q); //!\n});"),
     "request")
case("minimal_lambda_int_param",
     minimal("app.MapGet(\"/a\", (int q) =>\n{\n    var c = new SqlCommand(\"SELECT \" + q); //!\n});"),
     "sanitised")
case("minimal_method_group",
     minimal("app.MapPost(\"/a\", Handle);\nstatic void Handle(string q)\n{\n"
             "    var c = new SqlCommand(\"SELECT \" + q); //!\n}"), "request")
case("minimal_static_method_group",
     minimal("app.MapPut(\"/a\", Endpoints.Handle);",
             "static class Endpoints\n{\n    public static void Handle(string q)\n    {\n"
             "        var c = new SqlCommand(\"SELECT \" + q); //!\n    }\n}\n"), "request")
case("minimal_chained_registration",
     minimal("app.MapGroup(\"/g\").MapGet(\"/a\", Endpoints.One).MapGet(\"/b\", Endpoints.Two);",
             "static class Endpoints\n{\n    public static void One() { }\n    public static void Two(string q)\n"
             "    {\n        var c = new SqlCommand(\"SELECT \" + q); //!\n    }\n}\n"), "request")
case("minimal_registered_service_param",
     minimal("builder.Services.AddSingleton<Catalog>();\napp.MapGet(\"/a\", (Catalog cat) =>\n{\n"
             "    var c = new SqlCommand(\"SELECT \" + cat.Name); //!\n});",
             "public class Catalog { public string Name { get; set; } = \"c\"; }\n"), "unknown")
case("minimal_instance_registered_service",
     minimal("builder.Services.AddSingleton(new Catalog());\napp.MapGet(\"/a\", (Catalog cat) =>\n{\n"
             "    var c = new SqlCommand(\"SELECT \" + cat.Name); //!\n});",
             "public class Catalog { public string Name { get; set; } = \"c\"; }\n"), "unknown")
case("httpcontext_query",
     minimal("app.MapGet(\"/a\", (HttpContext ctx) =>\n{\n"
             "    var c = new SqlCommand(\"SELECT \" + ctx.Request.Query[\"q\"]); //!\n});"), "request")
case("httpcontext_form",
     minimal("app.MapPost(\"/a\", (HttpContext ctx) =>\n{\n"
             "    var c = new SqlCommand(\"SELECT \" + ctx.Request.Form[\"q\"]); //!\n});"), "request")
case("httpcontext_headers",
     minimal("app.MapGet(\"/a\", (HttpContext ctx) =>\n{\n"
             "    var c = new SqlCommand(\"SELECT \" + ctx.Request.Headers[\"X-Q\"]); //!\n});"), "request")
case("httpcontext_cookies",
     minimal("app.MapGet(\"/a\", (HttpContext ctx) =>\n{\n"
             "    var c = new SqlCommand(\"SELECT \" + ctx.Request.Cookies[\"q\"]); //!\n});"), "request")
case("httpcontext_route_values",
     minimal("app.MapGet(\"/a/{q}\", (HttpContext ctx) =>\n{\n"
             "    var c = new SqlCommand(\"SELECT \" + ctx.Request.RouteValues[\"q\"]); //!\n});"), "request")
case("httpcontext_path",
     minimal("app.MapGet(\"/a\", (HttpContext ctx) =>\n{\n"
             "    var c = new SqlCommand(\"SELECT \" + ctx.Request.Path); //!\n});"), "request")
case("httpcontext_querystring",
     minimal("app.MapGet(\"/a\", (HttpContext ctx) =>\n{\n"
             "    var c = new SqlCommand(\"SELECT \" + ctx.Request.QueryString.Value); //!\n});"), "request")
case("request_read_from_json",
     minimal("app.MapPost(\"/a\", async (HttpRequest req) =>\n{\n    var o = await req.ReadFromJsonAsync<Note>();\n"
             "    var c = new SqlCommand(\"SELECT \" + o.Text); //!\n});",
             "public record Note(string Text);\n"), "request")
case("request_read_form",
     minimal("app.MapPost(\"/a\", async (HttpContext ctx) =>\n{\n    var f = await ctx.Request.ReadFormAsync();\n"
             "    var c = new SqlCommand(\"SELECT \" + f[\"q\"]); //!\n});"), "request")
case("controller_request_property",
     ctl(A % ("", "        var c = new SqlCommand(\"SELECT \" + Request.Query[\"q\"]); //!")), "request")
case("cancellation_token_not_request",
     minimal("app.MapGet(\"/a\", (System.Threading.CancellationToken ct) =>\n{\n"
             "    var c = new SqlCommand(\"SELECT \" + ct.GetHashCode()); //!\n});"), "sanitised")

# ---- sinks ------------------------------------------------------------------------------------------------
case("sqlite_command", USINGS.replace("Microsoft.Data.SqlClient", "Microsoft.Data.Sqlite") +
     "public class AController : ControllerBase\n{\n    public void Get(string q)\n    {\n"
     "        var c = new SqliteCommand(\"SELECT \" + q); //!\n    }\n}\n", "request")
case("npgsql_command", USINGS.replace("Microsoft.Data.SqlClient", "Npgsql") +
     "public class AController : ControllerBase\n{\n    public void Get(string q)\n    {\n"
     "        var c = new NpgsqlCommand(\"SELECT \" + q); //!\n    }\n}\n", "request")
case("mysql_command_not_in_facts", USINGS.replace("Microsoft.Data.SqlClient", "MySqlConnector") +
     "public class AController : ControllerBase\n{\n    public void Get(string q)\n    {\n"
     "        var c = new MySqlCommand(\"SELECT \" + q); //!\n    }\n}\n", "request")
case("command_text_assignment",
     ctl(A % ("string q", "        var c = new SqlCommand();\n        c.CommandText = \"SELECT \" + q; //!")),
     "request")
case("command_text_initializer",
     ctl(A % ("string q", "        var c = new SqlCommand { CommandText = \"SELECT \" + q }; //!")), "request")
case("command_text_fixed",
     ctl(A % ("string q", "        var c = new SqlCommand();\n        c.CommandText = \"SELECT 1\"; //!")), "fixed")
case("command_text_open_receiver",
     ctl(A % ("string q", "        var c = Factory.Make();\n        c.CommandText = \"SELECT \" + q; //!")),
     "request")
case("create_command_receiver",
     ctl(A % ("string q", "        using var conn = new SqlConnection(\"x\");\n        var c = conn.CreateCommand();\n"
                          "        c.CommandText = \"SELECT \" + q; //!")), "request")
case("dapper_query_request",
     ctl(A % ("string q", "        using var conn = new SqlConnection(\"x\");\n"
                          "        var r = conn.Query<int>(\"SELECT \" + q); //!")), "request")
case("dapper_query_bound",
     ctl(A % ("string q", "        using var conn = new SqlConnection(\"x\");\n"
                          "        var r = conn.Query<int>(\"SELECT 1 WHERE a = @q\", new { q }); //!")), "bound")
case("dapper_execute_async_bound",
     ctl(A % ("string q", "        using var conn = new SqlConnection(\"x\");\n"
                          "        conn.ExecuteAsync(\"DELETE FROM t WHERE a = @q\", new { q }); //!")), "bound")
case("dapper_named_sql_argument",
     ctl(A % ("string q", "        using var conn = new SqlConnection(\"x\");\n"
                          "        conn.Execute(param: null, sql: \"DELETE FROM t WHERE a = '\" + q + \"'\"); //!")),
     "request")
case("dapper_open_receiver",
     ctl(A % ("string q", "        var conn = Factory.Open();\n"
                          "        var r = conn.QueryFirstOrDefault<int>(\"SELECT \" + q); //!")), "request")
case("dapper_static_call",
     ctl(A % ("string q", "        using var conn = new SqlConnection(\"x\");\n"
                          "        var r = SqlMapper.Query<int>(conn, \"SELECT \" + q); //!")), "request")
EF = "    private readonly Shop _db = null!;\n"
EFX = "public class Shop : DbContext { public DbSet<Item> Items => Set<Item>(); }\n" \
      "public class Item { public int Id { get; set; } }\n"
case("ef_from_sql_raw_request",
     ctl(EF + A % ("string q", "        var r = _db.Items.FromSqlRaw(\"SELECT \" + q); //!"), EFX), "request")
case("ef_from_sql_raw_params_bound",
     ctl(EF + A % ("string q", "        var r = _db.Items.FromSqlRaw(\"SELECT * FROM I WHERE a = {0}\", q); //!"),
         EFX), "bound")
case("ef_execute_sql_raw",
     ctl(EF + A % ("string q", "        _db.Database.ExecuteSqlRaw(\"DELETE FROM I WHERE a = '\" + q + \"'\"); //!"),
         EFX), "request")
case("ef_execute_sql_raw_async",
     ctl(EF + A % ("string q", "        _db.Database.ExecuteSqlRawAsync(\"DELETE \" + q); //!"), EFX), "request")
case("ef_sql_query_raw",
     ctl(EF + A % ("string q", "        var r = _db.Database.SqlQueryRaw<int>(\"SELECT \" + q); //!"), EFX),
     "request")
case("ef_from_sql_interpolated_literal",
     ctl(EF + A % ("string q", "        var r = _db.Items.FromSqlInterpolated($\"SELECT * FROM I WHERE a = {q}\"); //!"),
         EFX), "bound")
case("ef_from_sql_literal",
     ctl(EF + A % ("string q", "        var r = _db.Items.FromSql($\"SELECT * FROM I WHERE a = {q}\"); //!"), EFX),
     "bound")
case("ef_execute_sql_interpolated_literal",
     ctl(EF + A % ("string q", "        _db.Database.ExecuteSqlInterpolated($\"DELETE FROM I WHERE a = {q}\"); //!"),
         EFX), "bound")
case("ef_from_sql_interpolated_variable",
     ctl(EF + A % ("string q", "        string s = $\"SELECT * FROM I WHERE a = '{q}'\";\n"
                               "        var r = _db.Items.FromSqlInterpolated(s); //!"), EFX), "request")
case("ef_open_receiver_interpolated_not_bound",
     ctl(A % ("string q", "        var db = Factory.Make();\n"
                          "        var r = db.Items.FromSqlInterpolated($\"SELECT * FROM I WHERE a = {q}\"); //!")),
     "unknown")
case("ef_open_receiver_raw",
     ctl(A % ("string q", "        var db = Factory.Make();\n        var r = db.Items.FromSqlRaw(\"SELECT \" + q); //!")),
     "request")
case("ef_open_receiver_constant_text",
     ctl(A % ("string q", "        var db = Factory.Make();\n        var r = db.Items.FromSqlRaw(\"SELECT 1\"); //!")),
     "fixed")
# a DbSet property of a DbContext the file declares: the receiver's type is known
EFD = "public class Bin : DbContext { public DbSet<Widget> Widgets { get; set; } }\n" \
      "public class Widget { public int Id { get; set; } }\n"
EFF = "    private readonly Bin _bin;\n    public GadgetController(Bin bin) { _bin = bin; }\n"
case("ef_known_dbset_raw_request",
     ctl(EFF + A % ("string q", "        var r = _bin.Widgets.FromSqlRaw(\"SELECT * FROM W WHERE N = '\" + q + \"'\").ToList(); //!"),
         EFD), "request")
case("ef_known_facade_execute_raw_request",
     ctl(EFF + A % ("string q", "        _bin.Database.ExecuteSqlRaw(\"DELETE FROM W WHERE N = '\" + q + \"'\"); //!"), EFD),
     "request")
case("ef_known_facade_execute_raw_async_request",
     ctl(EFF + A % ("string q", "        _bin.Database.ExecuteSqlRawAsync($\"DELETE FROM W WHERE N = '{q}'\"); //!"), EFD),
     "request")
case("ef_known_dbset_interpolated_literal_bound",
     ctl(EFF + A % ("string q", "        var r = _bin.Widgets.FromSqlInterpolated($\"SELECT * FROM W WHERE N = {q}\").ToList(); //!"),
         EFD), "bound")
case("ef_known_set_from_sql_literal_bound",
     ctl(EFF + A % ("string q", "        var r = _bin.Set<Widget>().FromSql($\"SELECT * FROM W WHERE N = {q}\"); //!"), EFD),
     "bound")
case("ef_known_facade_execute_interpolated_literal_bound",
     ctl(EFF + A % ("string q", "        _bin.Database.ExecuteSqlInterpolated($\"DELETE FROM W WHERE N = {q}\"); //!"), EFD),
     "bound")
case("ef_known_dbset_interpolated_string_variable_request",
     ctl(EFF + A % ("string q", "        string s = $\"SELECT * FROM W WHERE N = '{q}'\";\n"
                               "        var r = _bin.Widgets.FromSqlInterpolated(s); //!"), EFD), "request")
case("ef_known_dbset_interpolated_constant_text_fixed",
     ctl(EFF + A % ("string q", "        var r = _bin.Widgets.FromSqlInterpolated($\"SELECT * FROM W\"); //!"), EFD),
     "fixed")
case("file_class_method_named_from_sql_interpolated",
     ctl(A % ("string q", "        new Ledger().FromSqlInterpolated(\"SELECT \" + q); //!"),
         "public class Ledger\n{\n    public void FromSqlInterpolated(string text)\n    {\n"
         "        var c = new SqlCommand(text); //!\n    }\n}\n"), "none", "request")
case("file_extension_named_from_sql_interpolated",
     ctl(EFF + A % ("string q", "        var r = _bin.Widgets.FromSqlInterpolated($\"SELECT * FROM W WHERE N = {q}\"); //!"),
         EFD + "public static class LedgerExt\n{\n"
         "    public static IQueryable<T> FromSqlInterpolated<T>(this DbSet<T> s, string text) where T : class\n"
         "    {\n        var c = new SqlCommand(text); //!\n        return s;\n    }\n}\n"), "none", "request")
case("file_extension_of_that_name_out_of_scope_not_bound",
     ctl(EFF + A % ("string q", "        var r = _bin.Widgets.FromSqlInterpolated($\"SELECT * FROM W WHERE N = {q}\"); //!"),
         EFD + "namespace Elsewhere\n{\npublic static class LedgerExt\n{\n"
         "    public static IQueryable<T> FromSqlInterpolated<T>(this DbSet<T> s, string text) where T : class\n"
         "    {\n        return s;\n    }\n}\n}\n"), "unknown")
# the parser binds these to EF (round 7: an interpolated string converts to FormattableString); a bound reading
# of the holes holds only on the same terms as for a call left unbound (lib_sure)
case("ef_bound_interpolated_local_function_of_that_name",
     ctl(EFF + A % ("string q", "        var r = _bin.Widgets.FromSqlInterpolated($\"SELECT * FROM W WHERE N = {q}\"); //!\n"
                               "        static int FromSqlInterpolated(int x) => x;"), EFD), "unknown")
case("ef_bound_facade_interpolated_method_of_that_name_elsewhere",
     ctl(EFF + A % ("string q", "        _bin.Database.ExecuteSqlInterpolated($\"DELETE FROM W WHERE N = {q}\"); //!"),
         EFD + "public class Tally\n{\n    public int ExecuteSqlInterpolated(int n) { return n; }\n}\n"), "unknown")
case("ef_bound_interpolated_unknown_using",
     "using Vendor.Unseen.Data;\n" +
     ctl(EFF + A % ("string q", "        var r = _bin.Widgets.FromSqlInterpolated($\"SELECT * FROM W WHERE N = {q}\"); //!"),
         EFD), "unknown")
case("ef_bound_interpolated_unknown_static_using",
     "using static Vendor.Unseen.SqlText;\n" +
     ctl(EFF + A % ("string q", "        _bin.Database.ExecuteSqlInterpolated($\"DELETE FROM W WHERE N = {q}\"); //!"),
         EFD), "unknown")
case("ef_bound_interpolated_alias_using_known",
     "using W = Vendor.Unseen.Data;\n" +
     ctl(EFF + A % ("string q", "        var r = _bin.Widgets.FromSqlInterpolated($\"SELECT * FROM W WHERE N = {q}\"); //!"),
         EFD), "bound")
case("ef_bound_interpolated_conditional_receiver",
     ctl(EFF + A % ("string q", "        var w = _bin.Widgets;\n"
                               "        var r = w?.FromSqlInterpolated($\"SELECT * FROM W WHERE N = {q}\"); //!"), EFD),
     "bound")
case("ef_bound_interpolated_constant_holes_fixed_whatever_the_terms",
     ctl(EFF + A % ("string q", "        var r = _bin.Widgets.FromSqlInterpolated($\"SELECT * FROM W WHERE N = {7}\"); //!\n"
                               "        static int FromSqlInterpolated(int x) => x;"), EFD), "fixed")
# an extension method called through its type is the same call as on its object: the object is not the text
case("ef_static_form_raw_request",
     ctl(EFF + A % ("string q", "        var r = RelationalQueryableExtensions.FromSqlRaw(_bin.Widgets, \"SELECT \" + q); //!"),
         EFD), "request")
case("ef_static_form_facade_raw_request",
     ctl(EFF + A % ("string q", "        RelationalDatabaseFacadeExtensions.ExecuteSqlRaw(_bin.Database, \"DELETE \" + q); //!"),
         EFD), "request")
case("ef_static_form_raw_constant_text_fixed",
     ctl(EFF + A % ("string q", "        var r = RelationalQueryableExtensions.FromSqlRaw(_bin.Widgets, \"SELECT 1\"); //!"),
         EFD), "fixed")
case("ef_static_form_raw_values_bound",
     ctl(EFF + A % ("string q", "        var r = RelationalQueryableExtensions.FromSqlRaw(_bin.Widgets, "
                               "\"SELECT * FROM W WHERE N = {0}\", q); //!"), EFD), "bound")
case("ef_static_form_interpolated_literal_bound",
     ctl(EFF + A % ("string q", "        var r = RelationalQueryableExtensions.FromSqlInterpolated(_bin.Widgets, "
                               "$\"SELECT * FROM W WHERE N = {q}\"); //!"), EFD), "bound")
case("ef_static_form_interpolated_method_of_that_name",
     ctl(EFF + A % ("string q", "        RelationalDatabaseFacadeExtensions.ExecuteSqlInterpolated(_bin.Database, "
                               "$\"DELETE FROM W WHERE N = {q}\"); //!"),
         EFD + "public class Tally\n{\n    public int ExecuteSqlInterpolated(int n) { return n; }\n}\n"), "unknown")
case("ef_static_form_global_qualified_raw_request",
     ctl(EFF + A % ("string q", "        var r = global::Microsoft.EntityFrameworkCore.RelationalQueryableExtensions"
                               ".FromSqlRaw(_bin.Widgets, \"SELECT \" + q); //!"), EFD), "request")
case("dapper_static_form_request",
     ctl(A % ("string q, Microsoft.Data.SqlClient.SqlConnection c",
              "        var r = SqlMapper.Query<int>(c, \"SELECT \" + q); //!")), "request")
case("dapper_static_form_param_bound",
     ctl(A % ("string q, Microsoft.Data.SqlClient.SqlConnection c",
              "        var r = SqlMapper.Query<int>(c, \"SELECT a FROM t WHERE b = @q\", new { q }); //!")), "bound")
# Dapper's `param` beside the text: bound when shaped as Dapper takes it, or when the call is Dapper's for certain
case("dapper_open_receiver_text_param_request",
     ctl(A % ("string q", "        var db = Factory.Make();\n"
                          "        db.Execute(\"Server=x\", \"DELETE FROM t WHERE a = '\" + q + \"'\"); //!")), "request")
case("dapper_open_receiver_anonymous_param_bound",
     ctl(A % ("string q", "        var db = Factory.Make();\n"
                          "        db.Execute(\"DELETE FROM t WHERE a = @q\", new { q }); //!")), "bound")
case("dapper_open_receiver_param_of_unknown_type_unknown",
     ctl(A % ("string q", "        var db = Factory.Make();\n        var p = Factory.Params();\n"
                          "        db.Execute(\"DELETE FROM t WHERE a = @q\", p); //!")), "unknown")
case("dapper_known_connection_text_param_bound",
     ctl(A % ("string q, System.Data.IDbConnection c",
              "        c.Execute(\"Server=x\", \"DELETE FROM t WHERE a = '\" + q + \"'\"); //!")), "bound")
case("dapper_known_connection_text_param_unknown_using_request",
     "using Vendor.Unseen.Data;\n" +
     ctl(A % ("string q, System.Data.IDbConnection c",
              "        c.Execute(\"Server=x\", \"DELETE FROM t WHERE a = '\" + q + \"'\"); //!")), "request")
case("dapper_known_connection_text_param_method_of_that_name_request",
     ctl(A % ("string q, System.Data.IDbConnection c",
              "        c.Execute(\"Server=x\", \"DELETE FROM t WHERE a = '\" + q + \"'\"); //!"),
         "public class Runner\n{\n    public void Execute(int n) { }\n}\n"), "request")
case("dapper_known_connection_anonymous_param_unknown_using_bound",
     "using Vendor.Unseen.Data;\n" +
     ctl(A % ("string q, System.Data.IDbConnection c",
              "        c.Execute(\"DELETE FROM t WHERE a = @q\", new { q }); //!")), "bound")
case("dapper_static_form_text_param_unknown_using_request",
     "using Vendor.Unseen.Data;\n" +
     ctl(A % ("string q, System.Data.IDbConnection c",
              "        SqlMapper.Execute(c, \"Server=x\", \"DELETE FROM t WHERE a = '\" + q + \"'\"); //!")), "request")
case("process_start_two_args",
     ctl(A % ("string q", "        Process.Start(\"/bin/sh\", \"-c \" + q); //!")), "request")
case("process_start_fixed",
     ctl(A % ("string q", "        Process.Start(\"git\", \"status\"); //!")), "fixed")
case("process_start_one_arg",
     ctl(A % ("string q", "        Process.Start(q); //!")), "request")
case("process_start_argument_list",
     ctl(A % ("string q", "        Process.Start(\"git\", new[] { \"log\", \"--\", q }); //!")), "bound")
case("process_start_argument_list_option_request",       # (no "--": `--output=...` is an option of git log)
     ctl(A % ("string q", "        Process.Start(\"git\", new[] { \"log\", q }); //!")), "request")
case("process_start_argument_list_shell",
     ctl(A % ("string q", "        Process.Start(\"bash\", new List<string> { \"-c\", q }); //!")), "request")
case("psi_ctor_two_args",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"tool\", \"--name \" + q); //!")), "request")
case("psi_file_name",
     ctl(A % ("string q", "        var p = new ProcessStartInfo();\n        p.FileName = q; //!")), "request")
case("psi_arguments",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"tool\");\n        p.Arguments = \"-n \" + q; //!")),
     "request")
case("psi_arguments_initializer",
     ctl(A % ("string q", "        var p = new ProcessStartInfo { FileName = \"tool\", Arguments = q }; //!")),
     "request")
case("psi_start_info_member",
     ctl(A % ("string q", "        var pr = new Process();\n        pr.StartInfo.FileName = \"tool\";\n"
                          "        pr.StartInfo.Arguments = q; //!\n        pr.Start(); //!")), "request", "request")
case("psi_started_whole",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"tool\");\n        p.Arguments = \"-n \" + q;\n"
                          "        Process.Start(p); //!")), "request")
case("psi_started_fixed",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"tool\", \"-n 1\");\n        Process.Start(p); //!")),
     "fixed")
case("psi_started_after_hand_off",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"tool\");\n        Tune(p, q);\n"
                          "        Process.Start(p); //!") +
         "    private static void Tune(ProcessStartInfo p, string a) { p.Arguments = a; }\n"), "unknown")
case("psi_born_with_process",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"tool\", q);\n"
                          "        var pr = new Process { StartInfo = p };\n        pr.Start(); //!")), "request")
case("psi_born_with_process_fixed",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"tool\", \"-v\");\n"
                          "        var pr = new Process { StartInfo = p };\n        pr.Start(); //!")), "fixed")
case("psi_changed_through_the_process",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"tool\", \"-v\");\n"
                          "        using (var pr = new Process { StartInfo = p }) { pr.StartInfo.Arguments = q;\n"
                          "            Process.Start(p); //!\n        }")), "request")
case("psi_stored_later_into_a_process",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"tool\", \"-v\");\n        var pr = new Process();\n"
                          "        pr.StartInfo = p;\n        pr.StartInfo.Arguments = q;\n        Process.Start(p); //!")),
     "unknown")
case("psi_stored_into_a_field_process",
     ctl("    private readonly Process _pr = new Process();\n" +
         A % ("string q", "        var p = new ProcessStartInfo(\"tool\", \"-v\");\n        _pr.StartInfo = p;\n"
                          "        Change(q);\n        Process.Start(p); //!") +
         "    private void Change(string a) { _pr.StartInfo.Arguments = a; }\n"), "unknown")
case("psi_replaced_after_the_process_took_it",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"tool\", q);\n"
                          "        var pr = new Process { StartInfo = p };\n"
                          "        p = new ProcessStartInfo(\"tool\", \"-v\");\n        pr.Start(); //!")), "unknown")
case("psi_alias_variable",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"tool\", \"-v\");\n        var p2 = p;\n"
                          "        p2.Arguments = q;\n        Process.Start(p); //!")), "unknown")
case("psi_changed_in_a_lambda_a_library_runs",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"tool\", \"-v\");\n"
                          "        Task.Run(() => p.Arguments = q).Wait();\n        Process.Start(p); //!")), "request")
case("start_info_read_out_of_the_process",
     ctl(A % ("string q", "        var pr = new Process();\n        pr.StartInfo.FileName = \"tool\";\n"
                          "        var si = pr.StartInfo;\n        si.Arguments = q;\n        pr.Start(); //!")),
     "unknown")
case("argument_list_add_bound",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"git\");\n        p.ArgumentList.Add(\"log\");\n"
                          "        p.ArgumentList.Add(\"--\");\n"
                          "        p.ArgumentList.Add(q); //!\n        Process.Start(p); //!")), "bound", "bound")
case("argument_list_add_after_shell_c_twin",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"bash\");\n        p.ArgumentList.Add(\"-c\");\n"
                          "        p.ArgumentList.Add(q); //!\n        Process.Start(p); //!")), "request", "request")
case("argument_list_add_after_cmd_c_twin",
     ctl(A % ("string q", "        var p = new ProcessStartInfo { FileName = \"cmd.exe\" };\n"
                          "        p.ArgumentList.Add(\"/c\");\n        p.ArgumentList.Add(q); //!")), "request")
case("argument_list_add_after_pwsh_command_twin",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"pwsh\");\n        p.ArgumentList.Add(\"-Command\");\n"
                          "        p.ArgumentList.Add(q); //!")), "request")
case("argument_list_shell_without_c",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"bash\");\n        p.ArgumentList.Add(\"script.sh\");\n"
                          "        p.ArgumentList.Add(q); //!")), "bound")
case("argument_list_add_literal",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"git\");\n        p.ArgumentList.Add(\"log\"); //!")),
     "bound")
case("argument_list_initializer",
     ctl(A % ("string q", "        var p = new ProcessStartInfo { FileName = \"git\", ArgumentList = { \"log\", \"--\", q } };"
                          " //!")), "bound")
case("argument_list_program_unknown",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(Tools.Pick());\n        p.ArgumentList.Add(q); //!")),
     "unknown")

# ---- what binds a value beside the text ------------------------------------------------------------------
case("parameters_add_with_value",
     ctl(A % ("string q", "        var c = new SqlCommand(\"SELECT * FROM t WHERE a = @a\"); //!\n"
                          "        c.Parameters.AddWithValue(\"@a\", q);")), "bound")
case("parameters_add",
     ctl(A % ("string q", "        var c = new SqlCommand();\n        c.CommandText = \"SELECT * FROM t WHERE a = @a\";"
                          " //!\n        c.Parameters.Add(new SqlParameter(\"@a\", q));")), "bound")
case("parameters_with_request_text",
     ctl(A % ("string q", "        var c = new SqlCommand(\"SELECT * FROM t WHERE a = @a OR b = '\" + q + \"'\");"
                          " //!\n        c.Parameters.AddWithValue(\"@a\", q);")), "request")
case("ef_parameter_array",
     ctl(EF + A % ("string q", "        var r = _db.Items.FromSqlRaw(\"SELECT * FROM I WHERE a = @p0\", "
                               "new object[] { q }); //!"), EFX), "bound")

# ---- sanitisers -------------------------------------------------------------------------------------------
G = "    [HttpGet]\n    public IActionResult Get(string q)\n    {\n%s\n        return Ok();\n    }\n"
case("int_parse", ctl(G % "        var c = new SqlCommand(\"SELECT \" + int.Parse(q)); //!"), "sanitised")
case("long_parse", ctl(G % "        var c = new SqlCommand(\"SELECT \" + long.Parse(q)); //!"), "sanitised")
case("guid_parse", ctl(G % "        var c = new SqlCommand($\"SELECT '{Guid.Parse(q)}'\"); //!"), "sanitised")
case("datetime_parse", ctl(G % "        var c = new SqlCommand($\"SELECT '{DateTime.Parse(q)}'\"); //!"),
     "sanitised")
case("decimal_parse", ctl(G % "        var c = new SqlCommand(\"SELECT \" + decimal.Parse(q)); //!"), "sanitised")
case("try_parse_returns",
     ctl(G % "        if (!int.TryParse(q, out var n)) return BadRequest();\n"
             "        var c = new SqlCommand(\"SELECT \" + q); //!"), "sanitised")
case("try_parse_throws",
     ctl(G % "        if (!Guid.TryParse(q, out var g)) throw new ArgumentException(\"q\");\n"
             "        var c = new SqlCommand(\"SELECT \" + q); //!"), "sanitised")
case("try_parse_out_value",
     ctl(G % "        if (!int.TryParse(q, out var n)) return BadRequest();\n"
             "        var c = new SqlCommand(\"SELECT \" + n); //!"), "sanitised")
case("try_parse_falls_through_twin",
     ctl(G % "        if (!int.TryParse(q, out var n)) { Console.WriteLine(\"not a number\"); }\n"
             "        var c = new SqlCommand(\"SELECT \" + q); //!"), "request")
case("try_parse_true_branch_only",
     ctl(G % "        if (int.TryParse(q, out var n)) { var a = new SqlCommand(\"SELECT \" + q); //!\n        }\n"
             "        var c = new SqlCommand(\"SELECT \" + q); //!"), "sanitised", "request")
case("enum_parse", ctl(G % "        var c = new SqlCommand(\"SELECT \" + Enum.Parse<Shade>(q)); //!",
                       "public enum Shade { Pale, Dark }\n"), "sanitised")
case("enum_try_parse",
     ctl(G % "        if (!Enum.TryParse<Shade>(q, out var s)) return BadRequest();\n"
             "        var c = new SqlCommand(\"SELECT \" + q); //!", "public enum Shade { Pale, Dark }\n"),
     "sanitised")
case("convert_to_int32", ctl(G % "        var c = new SqlCommand(\"SELECT \" + Convert.ToInt32(q)); //!"),
     "sanitised")
case("convert_to_string_of_text", ctl(G % "        var c = new SqlCommand(\"SELECT \" + Convert.ToString(q)); //!"),
     "request")
case("hashset_membership",
     ctl("    private static readonly HashSet<string> Cols = new() { \"name\", \"price\" };\n" +
         G % "        if (!Cols.Contains(q)) return BadRequest();\n        var c = new SqlCommand(\"SELECT \" + q); //!"),
     "sanitised")
case("hashset_ordinal_ignore_case",
     ctl(G % "        var cols = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { \"name\", \"price\" };\n"
             "        if (!cols.Contains(q)) return BadRequest();\n        var c = new SqlCommand(\"SELECT \" + q); //!"),
     "sanitised")
case("array_membership_linq",
     ctl(G % "        var cols = new[] { \"name\", \"price\" };\n        if (!cols.Contains(q)) return BadRequest();\n"
             "        var c = new SqlCommand(\"SELECT \" + q); //!"), "sanitised")
case("list_membership",
     ctl(G % "        var cols = new List<string> { \"name\", \"price\" };\n        if (!cols.Contains(q)) return BadRequest();\n"
             "        var c = new SqlCommand(\"SELECT \" + q); //!"), "sanitised")
case("mutable_collection_changed_later_twin",
     ctl("    private static readonly HashSet<string> Cols = new() { \"name\", \"price\" };\n" +
         G % "        if (!Cols.Contains(q)) return BadRequest();\n        var c = new SqlCommand(\"SELECT \" + q); //!" +
         "    [HttpPost]\n    public void Learn(string w) { Cols.Add(w); }\n"), "request")
case("mutable_local_changed_before_use_twin",
     ctl(G % "        var cols = new List<string> { \"name\" };\n        cols.Add(q);\n"
             "        if (!cols.Contains(q)) return BadRequest();\n        var c = new SqlCommand(\"SELECT \" + q); //!"),
     "request")
case("membership_not_returning",
     ctl(G % "        var cols = new[] { \"name\" };\n        if (!cols.Contains(q)) Console.WriteLine(\"odd\");\n"
             "        var c = new SqlCommand(\"SELECT \" + q); //!"), "request")
case("membership_checked_after_use",
     ctl(G % "        var cols = new[] { \"name\" };\n        var c = new SqlCommand(\"SELECT \" + q); //!\n"
             "        if (!cols.Contains(q)) return BadRequest();"), "request")
case("regex_anchored",
     ctl(G % "        if (!Regex.IsMatch(q, \"^[a-z]{1,20}\\\\z\")) return BadRequest();\n"
             "        var c = new SqlCommand(\"SELECT \" + q); //!"), "sanitised")
case("regex_anchored_verbatim",
     ctl(G % "        if (!Regex.IsMatch(q, @\"\\A[a-z0-9_]+\\z\")) return BadRequest();\n"
             "        var c = new SqlCommand(\"SELECT \" + q); //!"), "sanitised")
case("regex_dollar_lets_a_final_newline_through",
     ctl(G % "        if (!Regex.IsMatch(q, \"^[a-z]+$\")) return BadRequest();\n"
             "        Process.Start(\"/bin/sh\", \"-c \\\"tool \" + q + \" out\\\"\"); //!"), "request")
case("regex_upper_z_lets_a_final_newline_through",
     ctl(G % "        if (!Regex.IsMatch(q, @\"^[a-z]+\\Z\")) return BadRequest();\n"
             "        var c = new SqlCommand(\"SELECT \" + q); //!"), "request")
case("regex_verbatim_escaped_backslash_not_an_anchor",
     ctl(G % "        if (!Regex.IsMatch(q, @\"^[a-z]+\\\\z\")) return BadRequest();\n"
             "        var c = new SqlCommand(\"SELECT \" + q); //!"), "request")
case("regex_const_pattern",
     ctl("    private const string Word = @\"^[a-z]+\\z\";\n" +
         G % "        if (!Regex.IsMatch(q, Word)) return BadRequest();\n        var c = new SqlCommand(\"SELECT \" + q); //!"),
     "sanitised")
case("regex_pattern_from_config_proves_nothing",
     ctl(G % "        var pat = Environment.GetEnvironmentVariable(\"P\");\n"
             "        if (!Regex.IsMatch(q, pat)) return BadRequest();\n        var c = new SqlCommand(\"SELECT \" + q); //!"),
     "request")
case("regex_class_subtraction_not_translated",
     ctl(G % "        if (!Regex.IsMatch(q, @\"^[a-z-[aeiou]]+\\z\")) return BadRequest();\n"
             "        var c = new SqlCommand(\"SELECT \" + q); //!"), "request")
case("regex_unicode_category_not_translated",
     ctl(G % "        if (!Regex.IsMatch(q, @\"^\\p{L}+\\z\")) return BadRequest();\n"
             "        var c = new SqlCommand(\"SELECT \" + q); //!"), "request")
case("regex_unanchored",
     ctl(G % "        if (!Regex.IsMatch(q, \"[a-z]+\")) return BadRequest();\n"
             "        var c = new SqlCommand(\"SELECT \" + q); //!"), "request")
case("regex_permissive_pattern",
     ctl(G % "        if (!Regex.IsMatch(q, \"^.*$\")) return BadRequest();\n"
             "        var c = new SqlCommand(\"SELECT \" + q); //!"), "request")
case("regex_instance",
     ctl("    private static readonly Regex Word = new Regex(@\"^[a-z]+\\z\");\n" +
         G % "        if (!Word.IsMatch(q)) return BadRequest();\n        var c = new SqlCommand(\"SELECT \" + q); //!"),
     "sanitised")
case("regex_ignore_case_option_not_proved",
     ctl(G % "        if (!Regex.IsMatch(q, @\"^[a-z]+\\z\", RegexOptions.IgnorePatternWhitespace)) return BadRequest();\n"
             "        var c = new SqlCommand(\"SELECT \" + q); //!"), "request")
case("generated_regex",
     ctl("    [GeneratedRegex(@\"^[0-9]+\\z\")]\n    private static partial Regex Digits();\n" +
         G % "        if (!Digits().IsMatch(q)) return BadRequest();\n        var c = new SqlCommand(\"SELECT \" + q); //!"),
     "sanitised")
case("switch_statement_cases",
     ctl(G % "        switch (q)\n        {\n            case \"a\": break;\n            case \"b\": break;\n"
             "            default: return BadRequest();\n        }\n        var c = new SqlCommand(\"SELECT \" + q); //!"),
     "sanitised")
case("switch_statement_default_falls_through",
     ctl(G % "        switch (q)\n        {\n            case \"a\": break;\n            default: break;\n        }\n"
             "        var c = new SqlCommand(\"SELECT \" + q); //!"), "request")
case("switch_expression_maps_to_fixed",
     ctl(G % "        var col = q switch { \"a\" => \"alpha\", \"b\" => \"beta\", _ => throw new ArgumentException() };\n"
             "        var c = new SqlCommand(\"SELECT \" + col); //!"), "fixed")
case("switch_expression_default_passes_value",
     ctl(G % "        var col = q switch { \"a\" => \"alpha\", _ => q };\n"
             "        var c = new SqlCommand(\"SELECT \" + col); //!"), "request")
case("dictionary_lookup_fixed_values",
     ctl("    private static readonly Dictionary<string, string> Map = new() { [\"a\"] = \"alpha\" };\n" +
         G % "        if (!Map.TryGetValue(q, out var col)) return BadRequest();\n"
             "        var c = new SqlCommand(\"SELECT \" + col); //!"), "sanitised")
case("number_in_command_unsigned",
     ctl(G % "        var n = uint.Parse(q);\n        Process.Start(\"tool\", \"--n \" + n); //!"), "sanitised")
case("signed_number_in_command",
     ctl(G % "        var n = int.Parse(q);\n        Process.Start(\"tool\", \"--n \" + n); //!"), "request")
case("signed_number_proved_positive",
     ctl(G % "        var n = int.Parse(q);\n        if (n <= 0) return BadRequest();\n"
             "        Process.Start(\"tool\", \"--n \" + n); //!"), "sanitised")

# ---- carried through ---------------------------------------------------------------------------------------
case("through_field",
     ctl("    private string _q = \"\";\n" + A % ("string q", "        _q = q;\n        var c = new SqlCommand(_q); //!")),
     "request")
case("through_field_fixed",
     ctl("    private string _q = \"t\";\n" + A % ("string q", "        var c = new SqlCommand(_q); //!")), "fixed")
case("through_property",
     ctl("    public string Q { get; set; }\n" + A % ("string q", "        Q = q;\n        var c = new SqlCommand(Q); //!")),
     "request")
case("through_computed_property",
     ctl("    private string _q;\n    public string Q { get => \"SELECT \" + _q; set => _q = value; }\n" +
         A % ("string q", "        Q = q;\n        var c = new SqlCommand(Q); //!")), "request")
case("through_local_function",
     ctl(A % ("string q", "        string Wrap(string a) => \"SELECT \" + a;\n        var c = new SqlCommand(Wrap(q)); //!")),
     "request")
case("through_local_function_capture",
     ctl(A % ("string q", "        var t = q;\n        void Run() { var c = new SqlCommand(\"SELECT \" + t); //!\n"
                          "        }\n        Run();")), "request")
case("through_lambda",
     ctl(A % ("string q", "        Func<string, string> wrap = a => \"SELECT \" + a;\n"
                          "        var c = new SqlCommand(wrap(q)); //!")), "request")
case("through_lambda_capture_changed_later",
     ctl(A % ("string q", "        var t = \"x\";\n        Action run = () => { var c = new SqlCommand(\"SELECT \" + t); //!\n"
                          "        };\n        t = q;\n        run();")), "request")
case("through_string_builder",
     ctl(A % ("string q", "        var sb = new StringBuilder(\"SELECT \");\n        sb.Append(q);\n"
                          "        var c = new SqlCommand(sb.ToString()); //!")), "request")
case("through_string_builder_chain",
     ctl(A % ("string q", "        var sb = new StringBuilder();\n        sb.Append(\"SELECT \").Append(q).AppendLine();\n"
                          "        var c = new SqlCommand(sb.ToString()); //!")), "request")
case("string_builder_fixed",
     ctl(A % ("string q", "        var sb = new StringBuilder();\n        sb.Append(\"SELECT \");\n        sb.Append(1);\n"
                          "        var c = new SqlCommand(sb.ToString()); //!")), "fixed")
case("string_builder_append_format",
     ctl(A % ("string q", "        var sb = new StringBuilder();\n        sb.AppendFormat(\"SELECT {0}\", q);\n"
                          "        var c = new SqlCommand(sb.ToString()); //!")), "request")
case("through_string_format",
     ctl(A % ("string q", "        var c = new SqlCommand(string.Format(\"SELECT {0}\", q)); //!")), "request")
case("string_format_number",
     ctl(A % ("int q", "        var c = new SqlCommand(string.Format(\"SELECT {0:D}\", q)); //!")), "sanitised")
case("through_string_concat",
     ctl(A % ("string q", "        var c = new SqlCommand(string.Concat(\"SELECT \", q)); //!")), "request")
case("through_string_join",
     ctl(A % ("string q", "        var c = new SqlCommand(string.Join(\" \", new[] { \"SELECT\", q })); //!")),
     "request")
case("string_join_numbers",
     ctl(A % ("int q", "        var c = new SqlCommand(\"SELECT \" + string.Join(\",\", new[] { 1, q })); //!")),
     "sanitised")
case("through_interpolation_format_spec",
     ctl(A % ("string q", "        var c = new SqlCommand($\"SELECT {q,12:G}\"); //!")), "request")
case("interpolation_number_format_spec",
     ctl(A % ("int q", "        var c = new SqlCommand($\"SELECT {q:D5}\"); //!")), "sanitised")
case("through_ternary",
     ctl(A % ("string q, bool f", "        var c = new SqlCommand(f ? q : \"x\"); //!")), "request")
case("ternary_fixed",
     ctl(A % ("string q, bool f", "        var c = new SqlCommand(f ? \"a\" : \"b\"); //!")), "fixed")
case("through_switch_expression",
     ctl(A % ("string q, int k", "        var c = new SqlCommand(k switch { 1 => q, _ => \"x\" }); //!")), "request")
case("through_coalesce",
     ctl(A % ("string q", "        string d = null;\n        var c = new SqlCommand(d ?? q); //!")), "request")
case("through_coalesce_assignment",
     ctl(A % ("string q", "        string d = null;\n        d ??= q;\n        var c = new SqlCommand(d); //!")),
     "request")
case("through_tuple",
     ctl(A % ("string q", "        var t = (a: q, b: 2);\n        var c = new SqlCommand(t.a); //!")), "request")
case("through_tuple_deconstruction",
     ctl(A % ("string q", "        var (a, b) = (q, 2);\n        var c = new SqlCommand(a); //!")), "request")
case("through_out",
     ctl(A % ("string q", "        Fill(q, out var o);\n        var c = new SqlCommand(o); //!") +
         "    private static void Fill(string a, out string o) { o = \"SELECT \" + a; }\n"), "request")
case("through_ref",
     ctl(A % ("string q", "        var r = \"SELECT \";\n        Append(ref r, q);\n        var c = new SqlCommand(r); //!") +
         "    private static void Append(ref string r, string a) { r = r + a; }\n"), "request")
case("through_helper_return",
     ctl(A % ("string q", "        var c = new SqlCommand(Build(q)); //!") +
         "    private static string Build(string a) => \"SELECT \" + a;\n"), "request")
case("helper_with_int_parameter",
     ctl(A % ("string q", "        var c = new SqlCommand(Build(q.Length)); //!") +
         "    private static string Build(int a) => \"SELECT \" + a;\n"), "sanitised")
case("through_service_method",
     minimal("app.MapGet(\"/a\", (string q, Repo repo) => repo.Find(q));",
             "public class Repo\n{\n    public int Find(string term)\n    {\n"
             "        var c = new SqlCommand(\"SELECT \" + term); //!\n        return 0;\n    }\n}\n"), "request")
case("through_virtual_method_override",
     minimal("app.MapGet(\"/a\", (string q, Base b) => b.Find(q));",
             "public class Base\n{\n    public virtual int Find(string t) { return 0; }\n}\n"
             "public class Derived : Base\n{\n    public override int Find(string t)\n    {\n"
             "        var c = new SqlCommand(\"SELECT \" + t); //!\n        return 1;\n    }\n}\n"), "request")
case("through_interface",
     minimal("app.MapGet(\"/a\", (string q, IRepo r) => r.Find(q));",
             "public interface IRepo { int Find(string t); }\n"
             "public class SqlRepo : IRepo\n{\n    public int Find(string t)\n    {\n"
             "        var c = new SqlCommand(\"SELECT \" + t); //!\n        return 1;\n    }\n}\n"), "request")
case("through_constructor",
     ctl(A % ("string q", "        var w = new Wrapper(q);\n        var c = new SqlCommand(w.Text); //!"),
         "public class Wrapper\n{\n    public string Text { get; }\n    public Wrapper(string t) { Text = \"SELECT \" + t; }\n}\n"),
     "request")
case("through_record",
     ctl(A % ("string q", "        var w = new Box(q);\n        var c = new SqlCommand(\"SELECT \" + w.Text); //!"),
         "public record Box(string Text);\n"), "request")
case("through_static_field",
     ctl("    private static string Last = \"\";\n" +
         A % ("string q", "        Last = q;\n        var c = new SqlCommand(\"SELECT \" + Last); //!")), "request")
case("through_string_methods",
     ctl(A % ("string q", "        var c = new SqlCommand(\"SELECT \" + q.Trim().ToUpper().Replace(\"a\", \"b\")); //!")),
     "request")
case("through_await",
     ctl("    [HttpGet]\n    public async Task Get(string q)\n    {\n        var t = await Task.FromResult(q);\n"
         "        var c = new SqlCommand(\"SELECT \" + t); //!\n    }\n"), "request")
case("through_list_element",
     ctl(A % ("string q", "        var parts = new List<string> { \"SELECT\", q };\n"
                          "        var c = new SqlCommand(string.Join(\" \", parts)); //!")), "request")
case("through_foreach",
     ctl(A % ("string q", "        var sql = \"SELECT \";\n        foreach (var p in new[] { q }) sql += p;\n"
                          "        var c = new SqlCommand(sql); //!")), "request")
case("through_pattern_designation",
     ctl(A % ("object o", "        if (o is string s) { var c = new SqlCommand(\"SELECT \" + s); //!\n        }")),
     "request")
case("compound_assignment_text",
     ctl(A % ("string q", "        var sql = \"SELECT \";\n        sql += q;\n        var c = new SqlCommand(sql); //!")),
     "request")

case("overload_call_with_an_argument_of_unknown_type",
     ctl(A % ("string q", "        Two(Mystery.Wrap(q));\n        Two(\"x\");") +
         "    private static void Two(string s) { var c = new SqlCommand(s); //!\n    }\n"
         "    private static void Two(int s) { }\n"), "request")
case("overload_call_through_the_type_with_an_argument_of_unknown_type",
     ctl(A % ("string q", "        GadgetController.Two(Mystery.Wrap(q));\n        Two(\"x\");") +
         "    private static void Two(string s) { var c = new SqlCommand(s); //!\n    }\n"
         "    private static void Two(int s) { }\n"), "request")
case("overload_call_on_an_object_with_an_argument_of_unknown_type",
     ctl(A % ("string q", "        var b = new Crate();\n        b.Two(Mystery.Wrap(q));\n        b.Two(\"x\");"),
         "public class Crate\n{\n    public void Two(string s) { var c = new SqlCommand(s); //!\n    }\n"
         "    public void Two(int s) { }\n}\n"), "request")
case("overloaded_method_group_handed_to_a_library",
     ctl(A % ("string q", "        Mystery.Each(new[] { q }, Two);\n        Two(\"x\");") +
         "    private static void Two(string s) { var c = new SqlCommand(s); //!\n    }\n"
         "    private static void Two(int s) { }\n"), "unknown")

case("constructor_overloads_the_first_takes_a_number",
     ctl(A % ("string q", "        var b = new Pouch(q);\n        var c = new SqlCommand(b.T); //!"),
         "public class Pouch\n{\n    public string T;\n    public Pouch(int s) { T = \"1\"; }\n"
         "    public Pouch(string s) { T = s; }\n}\n"), "request")
case("constructor_overloads_argument_of_unknown_type",
     ctl(A % ("string q", "        var b = new Pouch(Mystery.Wrap(q));\n        var b2 = new Pouch(\"x\");"),
         "public class Pouch\n{\n    public Pouch(int s) { }\n"
         "    public Pouch(string s) { var c = new SqlCommand(s); //!\n    }\n}\n"), "request")
case("constructor_chained_with_this",
     ctl(A % ("string q", "        var b = new Pouch(q, 1);\n        var c = new SqlCommand(b.T); //!"),
         "public class Pouch\n{\n    public string T;\n    public Pouch(int s) { T = \"1\"; }\n"
         "    public Pouch(string s) { T = s; }\n    public Pouch(string s, int n) : this(s) { }\n}\n"), "request")

# ---- constants ----------------------------------------------------------------------------------------------
case("const_field", ctl("    private const string Table = \"items\";\n" +
                        A % ("string q", "        var c = new SqlCommand(\"SELECT * FROM \" + Table); //!")), "fixed")
case("static_readonly_field", ctl("    private static readonly string Table = \"items\";\n" +
                                  A % ("string q", "        var c = new SqlCommand(\"SELECT * FROM \" + Table); //!")),
     "fixed")
case("verbatim_string", ctl(A % ("string q", "        var c = new SqlCommand(@\"SELECT \"\"a\"\" FROM t\"); //!")),
     "fixed")
case("raw_string", ctl(A % ("string q", "        var c = /*!*/ new SqlCommand(\"\"\"\n            SELECT 1\n            \"\"\");")),
     "fixed")
case("string_empty_and_newline",
     ctl(A % ("string q", "        var c = new SqlCommand(\"SELECT 1\" + string.Empty + Environment.NewLine); //!")),
     "fixed")
case("nameof_is_fixed", ctl(A % ("string q", "        var c = new SqlCommand(\"SELECT \" + nameof(q)); //!")),
     "fixed")
case("escaped_braces_fixed",
     ctl(A % ("string q", "        var c = new SqlCommand($\"SELECT '{{q}}'\"); //!")), "fixed")
case("enum_member_text", ctl(A % ("string q", "        var c = new SqlCommand(\"SELECT \" + Shade.Dark); //!"),
                             "public enum Shade { Pale, Dark }\n"), "fixed")
case("char_literal", ctl(A % ("string q", "        var c = new SqlCommand(\"SELECT \" + 'x'); //!")), "fixed")
case("config_value_unknown",
     ctl("    private readonly Microsoft.Extensions.Configuration.IConfiguration _cfg;\n"
         "    public GadgetController(Microsoft.Extensions.Configuration.IConfiguration cfg) { _cfg = cfg; }\n" +
         A % ("string q", "        var c = new SqlCommand(\"SELECT \" + _cfg[\"Table\"]); //!")), "unknown")

# ---- no hiding places -------------------------------------------------------------------------------------
case("using_static_twin",
     USINGS + "using static System.Diagnostics.Process;\npublic class AController : ControllerBase\n{\n"
     "    public void Get(string q)\n    {\n        Start(\"/bin/sh\", \"-c \" + q); //!\n    }\n}\n", "request")
case("alias_of_sql_command_twin",
     USINGS + "using Cmd = Microsoft.Data.SqlClient.SqlCommand;\npublic class AController : ControllerBase\n{\n"
     "    public void Get(string q)\n    {\n        var c = new Cmd(\"SELECT \" + q); //!\n    }\n}\n", "request")
case("alias_of_process_twin",
     USINGS + "using Runner = System.Diagnostics.Process;\npublic class AController : ControllerBase\n{\n"
     "    public void Get(string q)\n    {\n        Runner.Start(\"/bin/sh\", \"-c \" + q); //!\n    }\n}\n", "request")
case("global_qualified_name",
     ctl(A % ("string q", "        var c = new global::Microsoft.Data.SqlClient.SqlCommand(\"SELECT \" + q); //!")),
     "request")
case("safe_sql_wrapper_twin",
     ctl(A % ("string q", "        var s = new SafeSql();\n        s.Query(\"SELECT \" + q);"),
         "public class SafeSql\n{\n    public void Query(string text)\n    {\n"
         "        var c = new SqlCommand(text); //!\n    }\n}\n"), "request")
case("wrapper_named_like_interpolated_api_twin",
     ctl(A % ("string q", "        var s = new Sql();\n        s.FromSqlInterpolated(\"SELECT \" + q);"),
         "public class Sql\n{\n    public void FromSqlInterpolated(string text)\n    {\n"
         "        var c = new SqlCommand(text); //!\n    }\n}\n"), "request")
case("own_method_named_execute_not_dapper",
     ctl(A % ("string q", "        var s = new Store();\n        s.Execute(\"x\" + q); //!"),
         "public class Store\n{\n    public void Execute(string text) { Console.WriteLine(text); }\n}\n"), "none")
case("sink_in_one_if_branch_twin",
     ctl(A % ("string q", "#if LEGACY\n        var c = new SqlCommand(\"SELECT \" + q); //!\n#endif")), "request")
case("worst_verdict_across_branches",
     ctl(A % ("string q", "#if DEBUG\n        var t = \"SELECT \" + q;\n#else\n        var t = \"SELECT 1\";\n#endif\n"
                          "        var c = new SqlCommand(t); //!")), "request")
case("elif_branch",
     ctl(A % ("string q", "#if ALPHA\n        var t = \"a\";\n#elif BETA\n        var t = q;\n#else\n        var t = \"c\";\n"
                          "#endif\n        var c = new SqlCommand(t); //!")), "request")
case("dynamic_receiver_unknown",
     ctl(A % ("string q", "        dynamic d = Factory.Make();\n        var c = new SqlCommand(\"SELECT \" + d.Name); //!")),
     "unknown")
case("reflection_unknown",
     ctl(A % ("string q", "        var v = typeof(Holder).GetProperty(\"Text\").GetValue(null);\n"
                          "        var c = new SqlCommand(\"SELECT \" + v); //!"),
         "public static class Holder { public static string Text => \"t\"; }\n"), "unknown")
case("delegate_parameter_unknown",
     ctl("    private static string Use(Func<string> f) { var c = new SqlCommand(f()); //!\n        return \"\"; }\n"),
     "unknown")
case("library_call_result_unknown",
     ctl(A % ("string q", "        var c = new SqlCommand(System.IO.File.ReadAllText(\"q.sql\")); //!")), "unknown")
case("library_call_of_request_text",
     ctl(A % ("string q", "        var c = new SqlCommand(System.Net.WebUtility.UrlDecode(q)); //!")), "request")
case("nested_class_handler",
     USINGS + "public class Outer\n{\n    public class InnerController : ControllerBase\n    {\n"
     "        public void Get(string q) { var c = new SqlCommand(\"SELECT \" + q); //!\n        }\n    }\n}\n",
     "request")
case("partial_class_parts",
     USINGS + "public partial class AController : ControllerBase\n{\n    private string _t = \"\";\n}\n"
     "public partial class AController\n{\n    public void Get(string q) { _t = q; var c = new SqlCommand(_t); //!\n"
     "    }\n}\n", "request")
case("generic_method",
     ctl(A % ("string q", "        var c = new SqlCommand(Pass<string>(q)); //!") +
         "    private static T Pass<T>(T v) => v;\n"), "request")
case("extension_method_of_file",
     ctl(A % ("string q", "        var c = new SqlCommand(q.Quoted()); //!"),
         "public static class Ext { public static string Quoted(this string s) => \"'\" + s + \"'\"; }\n"), "request")
case("async_lambda_handler",
     minimal("app.MapPost(\"/a\", async (string q) =>\n{\n    await Task.Yield();\n"
             "    var c = new SqlCommand(\"SELECT \" + q); //!\n});"), "request")
case("expression_bodied_action",
     ctl("    public int Get(string q) => new SqlCommand(\"SELECT \" + q).ExecuteNonQuery(); //!\n"), "request")
case("conditional_access_receiver",
     ctl(A % ("string q", "        SqlCommand c = new SqlCommand();\n        c?.Parameters.Clear();\n"
                          "        c.CommandText = \"SELECT \" + q; //!")), "request")
case("using_statement_block",
     ctl(A % ("string q", "        using (var c = new SqlCommand(\"SELECT \" + q)) //!\n        {\n        }")), "request")
case("try_catch_finally",
     ctl(A % ("string q", "        try { var c = new SqlCommand(\"SELECT \" + q); //!\n        }\n"
                          "        catch (Exception) { }\n        finally { }")), "request")
case("while_loop_building",
     ctl(A % ("string q", "        var s = \"\";\n        var i = 0;\n        while (i++ < 3) s += q;\n"
                          "        var c = new SqlCommand(s); //!")), "request")
case("unicode_escape_in_name",
     ctl(A % ("string q", "        var \\u0071q = q;\n        var c = new SqlCommand(\"SELECT \" + qq); //!")),
     "request")

# ---- the first adversarial review: one rule per class of finding, a case and its twin -------------------------
# A. Open world: a parameter reads as what the file's own calls pass only when nothing outside the file can call
# the method; entry points read the request by attribute and by base type, inherited too
PLAIN = USINGS + "namespace Quill.Data;\n"
case("open_public_method_of_plain_class_unknown",
     PLAIN + "public class Store\n{\n    public void Find(string q)\n    {\n"
     "        var c = new SqlCommand(\"SELECT \" + q); //!\n    }\n    public void Home() => Find(\"index\");\n}\n",
     "unknown")
case("closed_private_helper_constant_callers_fixed",
     PLAIN + "public class Store\n{\n    private void Find(string q)\n    {\n"
     "        var c = new SqlCommand(\"SELECT \" + q); //!\n    }\n    public void Home() => Find(\"index\");\n}\n",
     "fixed")
case("closed_public_method_of_private_nested_type_fixed",
     PLAIN + "public class Store\n{\n    private sealed class Inner\n    {\n        public void Find(string q)\n"
     "        {\n            var c = new SqlCommand(\"SELECT \" + q); //!\n        }\n    }\n"
     "    public void Home() => new Inner().Find(\"index\");\n}\n", "fixed")
case("open_override_with_private_callers_unknown",
     PLAIN + "public class Store : Base\n{\n    protected override void Find(string q)\n    {\n"
     "        var c = new SqlCommand(\"SELECT \" + q); //!\n    }\n    public void Home() => Find(\"index\");\n}\n"
     "public abstract class Base { protected abstract void Find(string q); }\n", "unknown")
case("open_private_method_handed_on_as_delegate_unknown",
     PLAIN + "public class Store\n{\n    private void Find(string q)\n    {\n"
     "        var c = new SqlCommand(\"SELECT \" + q); //!\n    }\n    public Action<string> Hand() => Find;\n"
     "    public void Home() => Find(\"index\");\n}\n", "unknown")
case("open_partial_class_unknown",
     PLAIN + "public partial class Store\n{\n    private void Find(string q)\n    {\n"
     "        var c = new SqlCommand(\"SELECT \" + q); //!\n    }\n    public void Home() => Find(\"index\");\n}\n",
     "unknown")
case("entry_lowercase_controller_suffix_request",
     PLAIN + "public class Docscontroller\n{\n    public void Find(string q)\n    {\n"
     "        var c = new SqlCommand(\"SELECT \" + q); //!\n    }\n}\n", "request")
case("entry_route_attribute_on_plain_class_request",
     PLAIN + "public class Docs\n{\n    [HttpGet(\"/d\")]\n    public void Find(string q)\n    {\n"
     "        var c = new SqlCommand(\"SELECT \" + q); //!\n    }\n}\n", "request")
case("entry_signalr_hub_method_request",
     "using Microsoft.AspNetCore.SignalR;\n" + PLAIN + "public class ChatHub : Hub\n{\n"
     "    public void Send(string q)\n    {\n        var c = new SqlCommand(\"SELECT \" + q); //!\n    }\n}\n",
     "request")
case("entry_jsinvokable_request",
     "using Microsoft.JSInterop;\n" + PLAIN + "public class Bridge\n{\n    [JSInvokable]\n"
     "    public static void Find(string q)\n    {\n        var c = new SqlCommand(\"SELECT \" + q); //!\n    }\n}\n",
     "request")
case("entry_blazor_parameter_request",
     "using Microsoft.AspNetCore.Components;\n" + PLAIN + "public class Search : ComponentBase\n{\n"
     "    [Parameter] public string Term { get; set; } = \"\";\n    protected override void OnInitialized()\n    {\n"
     "        var c = new SqlCommand(\"SELECT \" + Term); //!\n    }\n}\n", "request")
case("entry_blazor_supply_from_query_request",
     "using Microsoft.AspNetCore.Components;\n" + PLAIN + "public class Search : ComponentBase\n{\n"
     "    [SupplyParameterFromQuery] public string? Term { get; set; }\n    protected override void OnInitialized()\n"
     "    {\n        var c = new SqlCommand(\"SELECT \" + Term); //!\n    }\n}\n", "request")
case("entry_inherited_page_model_handler_request",
     page("", "public class Ledger2Model : LedgerModel\n{\n    public void OnGetFind(string q)\n    {\n"
              "        var c = new SqlCommand(\"SELECT \" + q); //!\n    }\n}\n"), "request")
case("entry_bind_properties_on_class_request",
     page("", "[BindProperties]\npublic class FindModel : PageModel\n{\n    public string Term { get; set; } = \"\";\n"
              "    public void OnPost()\n    {\n        var c = new SqlCommand(\"SELECT \" + Term); //!\n    }\n}\n"),
     "request")
case("entry_non_action_on_controller_unknown",
     ctl("    [NonAction]\n    public void Find(string q)\n    {\n        var c = new SqlCommand(\"SELECT \" + q); //!\n"
         "    }\n"), "unknown")
case("entry_action_guid_param_sanitised",
     ctl(A % ("Guid q", "        var c = new SqlCommand(\"SELECT \" + q); //!")), "sanitised")
# B. Default interface method bodies are read
case("interface_default_method_open_unknown",
     PLAIN + "public interface IStore\n{\n    void Find(string q)\n    {\n"
     "        var c = new SqlCommand(\"SELECT \" + q); //!\n    }\n}\n", "unknown")
case("interface_default_method_constant_fixed",
     PLAIN + "public interface IStore\n{\n    void Find()\n    {\n"
     "        var c = new SqlCommand(\"SELECT 1\"); //!\n    }\n}\n", "fixed")
# C. Declared types decide by the symbol they resolve to
case("alias_named_guid_is_text_request",
     "using Guid = System.String;\n" + ctl(A % ("Guid q", "        var c = new SqlCommand(\"SELECT \" + q); //!")),
     "request")
case("type_parameter_named_int_is_not_a_number_request",
     ctl("    [HttpGet]\n    public void Get<Int32>(Int32 q)\n    {\n"
         "        var c = new SqlCommand(\"SELECT \" + q); //!\n    }\n"), "request")
# D. The text of a value as .NET formats it
case("new_tostring_hides_nothing_from_concatenation_request",
     ctl(A % ("string q", "        var t = new Hid(q);\n        var c = new SqlCommand(\"S \" + t); //!"),
         "public class Term { protected readonly string Raw; public Term(string raw) { Raw = raw; }"
         " public override string ToString() => Raw; }\n"
         "public class Hid : Term { public Hid(string raw) : base(raw) { } public new string ToString() => \"[t]\"; }\n"),
     "request")
case("override_tostring_constant_fixed",
     ctl(A % ("string q", "        var t = new Term(q);\n        var c = new SqlCommand(\"S \" + t); //!"),
         "public class Term { private readonly string Raw; public Term(string raw) { Raw = raw; }"
         " public override string ToString() => \"term\"; }\n"), "fixed")
case("custom_format_provider_request",
     ctl(A % ("int q", "        var c = new SqlCommand(string.Format(new Fmt(), \"S {0}\", q)); //!"),
         "public class Fmt : IFormatProvider, ICustomFormatter { public object GetFormat(Type t) => this;"
         " public string Format(string f, object a, IFormatProvider p) => \"\" + a; }\n"), "unknown")
case("invariant_culture_format_sanitised",
     ctl(A % ("int q", "        var c = new SqlCommand(string.Format(System.Globalization.CultureInfo.InvariantCulture,"
                       " \"S {0}\", q)); //!")), "sanitised")
# E. A parsed number may be negative: not clean right after a dash
case("tryparse_after_dash_request",
     ctl(A % ("string q", "        if (!int.TryParse(q, out _)) return;\n"
                          "        var c = new SqlCommand(\"SELECT 1-\" + q + \" FROM T\"); //!")), "request")
case("tryparse_not_after_dash_sanitised",
     ctl(A % ("string q", "        if (!int.TryParse(q, out _)) return;\n"
                          "        var c = new SqlCommand(\"SELECT \" + q + \" FROM T\"); //!")), "sanitised")
case("guid_tryparse_after_dash_sanitised",
     ctl(A % ("string q", "        if (!Guid.TryParse(q, out _)) return;\n"
                          "        var c = new SqlCommand(\"SELECT 1-'\" + q + \"' FROM T\"); //!")), "sanitised")
# F. SQL that runs a parameter's value as a statement
case("sp_executesql_parameter_request",
     ctl(A % ("string q", "        var c = new SqlCommand(\"EXEC sp_executesql @stmt\"); //!\n"
                          "        c.Parameters.AddWithValue(\"@stmt\", \"SELECT \" + q);")), "request")
case("sp_executesql_fixed_statement_bound_values_bound",
     ctl(A % ("string q", "        var c = new SqlCommand(\"EXEC sp_executesql N'SELECT * FROM T WHERE N = @n',"
                          " N'@n nvarchar(50)', @n = @n\"); //!\n"
                          "        c.Parameters.AddWithValue(\"@n\", q);")), "bound")
case("exec_parenthesised_parameter_request",
     ctl(A % ("string q", "        var c = new SqlCommand();\n        c.Parameters.AddWithValue(\"@s\", q);\n"
                          "        c.CommandText = \"EXEC(@s)\"; //!")), "request")
case("exec_parameter_given_elsewhere_unknown",
     ctl("    private static void Fill(SqlCommand c) { }\n" +
         A % ("string q", "        var c = new SqlCommand(\"EXECUTE (@s)\"); //!\n        Fill(c);")), "unknown")
case("exec_parameter_value_a_call_may_change_unknown",
     ctl("    public class Holder { public string Text = \"\"; }\n"
         "    private static void Mutate(Holder h) { h.Text = \"SELECT 1\"; }\n" +
         A % ("string q", "        var h = new Holder { Text = q };\n        var c = new SqlCommand();\n"
                          "        c.Parameters.AddWithValue(\"@s\", h.Text);\n        Mutate(h);\n"
                          "        c.CommandText = \"EXEC(@s)\"; //!")), "unknown")
case("exec_parameter_local_a_local_function_writes_unknown",
     ctl(A % ("string q", "        var c = new SqlCommand();\n        c.Parameters.AddWithValue(\"@s\", q);\n"
                          "        void Reset() { q = \"SELECT 1\"; }\n        Reset();\n"
                          "        c.CommandText = \"EXEC(@s)\"; //!")), "unknown")
case("ordinary_stored_procedure_call_bound",
     ctl(A % ("string q", "        var c = new SqlCommand(\"EXEC dbo.Find @n\"); //!\n"
                          "        c.Parameters.AddWithValue(\"@n\", q);")), "bound")
case("dapper_sp_executesql_member_request",
     ctl(A % ("string q", "        using var cn = new SqlConnection(\"x\");\n"
                          "        var r = cn.Query<string>(\"EXEC sp_executesql @stmt\", new { stmt = \"SELECT \" + q }); //!")),
     "request")
case("dapper_bound_values_bound",
     ctl(A % ("string q", "        using var cn = new SqlConnection(\"x\");\n"
                          "        var r = cn.Query<string>(\"SELECT * FROM T WHERE N = @n\", new { n = q }); //!")),
     "bound")
# H. The environment a child process is given
case("child_environment_code_variable_request",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"git\");\n        p.ArgumentList.Add(\"fetch\");\n"
                          "        p.Environment[\"GIT_SSH_COMMAND\"] = q;\n        Process.Start(p); //!")), "request")
case("child_environment_other_variable_unknown",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"git\");\n        p.ArgumentList.Add(\"fetch\");\n"
                          "        p.Environment[\"TICKET\"] = q;\n        Process.Start(p); //!")), "unknown")
case("child_environment_written_out_bound",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"git\");\n        p.ArgumentList.Add(\"--\");\n"
                          "        p.ArgumentList.Add(q);\n"
                          "        p.Environment[\"GIT_TERMINAL_PROMPT\"] = \"0\";\n        Process.Start(p); //!")),
     "bound")
case("process_environment_inherited_request",
     ctl(A % ("string q", "        Environment.SetEnvironmentVariable(\"GIT_SSH_COMMAND\", q);\n"
                          "        Process.Start(\"git\", \"fetch\"); //!")), "request")
# I. A batch file reads its arguments as a command line
case("batch_file_argument_list_request",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(@\"C:\\deploy\\go.bat\");\n"
                          "        p.ArgumentList.Add(q); //!")), "request")
case("cmd_file_argv_start_request",
     ctl(A % ("string q", "        Process.Start(\"go.cmd\", new[] { \"--branch\", q }); //!")), "request")
case("exe_argument_list_unknown",         # a program the reading does not know (UNLISTED_PROGRAM_UNKNOWN)
     ctl(A % ("string q", "        var p = new ProcessStartInfo(@\"C:\\deploy\\go.exe\");\n"
                          "        p.ArgumentList.Add(q); //!")), "unknown")
case("exe_argument_list_data_program_bound",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(@\"C:\\Windows\\System32\\ping.exe\");\n"
                          "        p.ArgumentList.Add(q); //!")), "bound")
# J. An argument added to a start information handed on: its program may change
case("argument_list_after_helper_unknown",
     ctl("    private static void Shell(ProcessStartInfo p) => p.FileName = \"/bin/sh\";\n" +
         A % ("string q", "        var p = new ProcessStartInfo(\"echo\");\n        p.ArgumentList.Add(q); //!\n"
                          "        Shell(p);\n        Process.Start(p);")), "unknown")
# K. Regex options by the member they resolve to
case("regex_const_named_none_is_multiline_request",
     ctl("    private const RegexOptions None = RegexOptions.Multiline;\n"
         "    private static readonly Regex P = new Regex(\"^[a-z]+\\\\z\", None);\n" +
         A % ("string q", "        if (!P.IsMatch(q)) return;\n        var c = new SqlCommand(\"SELECT \" + q); //!")),
     "request")
case("regex_const_compiled_sanitised",
     ctl("    private const RegexOptions Opts = RegexOptions.Compiled | RegexOptions.CultureInvariant;\n"
         "    private static readonly Regex P = new Regex(\"^[a-z]+\\\\z\", Opts);\n" +
         A % ("string q", "        if (!P.IsMatch(q)) return;\n        var c = new SqlCommand(\"SELECT \" + q); //!")),
     "sanitised")
# L. Every combination of the symbols the #ifs test
case("lone_if_not_debug_check_left_out_request",
     ctl(A % ("string q", "#if !DEBUG\n        if (!Regex.IsMatch(q, \"^[a-z]+\\\\z\")) return;\n#endif\n"
                          "        var c = new SqlCommand(\"SELECT \" + q); //!")), "request")
case("if_not_debug_check_in_both_arms_sanitised",
     ctl(A % ("string q", "#if !DEBUG\n        if (!Regex.IsMatch(q, \"^[a-z]+\\\\z\")) return;\n#else\n"
                          "        if (!Regex.IsMatch(q, \"^[a-z]+\\\\z\")) return;\n#endif\n"
                          "        var c = new SqlCommand(\"SELECT \" + q); //!")), "sanitised")
case("two_symbols_combined_request",
     ctl(A % ("string q", "#if STRICT\n        if (!Regex.IsMatch(q, \"^[a-z]+\\\\z\")) return;\n#endif\n#if SORTABLE\n"
                          "        var c = new SqlCommand(\"SELECT \" + q); //!\n#endif")), "request")
# M. Sinks the reading did not know
case("data_adapter_select_text_request",
     ctl(A % ("string q", "        var a = new SqlDataAdapter(\"SELECT * FROM T WHERE N = '\" + q + \"'\", \"x\"); //!")),
     "request")
case("data_adapter_of_a_command_is_not_another_sink",
     ctl(A % ("string q", "        var c = new SqlCommand(\"SELECT 1\");\n        var a = new SqlDataAdapter(c); //!")),
     "none")
case("data_adapter_select_command_text_request",
     ctl(A % ("string q", "        var a = new SqlDataAdapter();\n        a.SelectCommand = new SqlCommand();\n"
                          "        a.SelectCommand.CommandText = \"SELECT \" + q; //!")), "request")
case("npgsql_data_source_command_request",
     "using Npgsql;\n" + ctl("    private readonly NpgsqlDataSource _ds = null!;\n" +
                             A % ("string q", "        var c = _ds.CreateCommand(\"SELECT \" + q); //!")), "request")
case("npgsql_data_source_command_bound_values_bound",
     "using Npgsql;\n" + ctl("    private readonly NpgsqlDataSource _ds = null!;\n" +
                             A % ("string q", "        var c = _ds.CreateCommand(\"SELECT * FROM t WHERE n = @n\"); //!\n"
                                              "        c.Parameters.AddWithValue(\"n\", q);")), "bound")
case("npgsql_copy_request",
     "using Npgsql;\n" + ctl(A % ("string q", "        using var cn = new NpgsqlConnection(\"x\");\n"
                                              "        using var w = cn.BeginTextImport(\"COPY \" + q + \" FROM STDIN\"); //!")),
     "request")
case("npgsql_copy_fixed",
     "using Npgsql;\n" + ctl(A % ("string q", "        using var cn = new NpgsqlConnection(\"x\");\n"
                                              "        using var w = cn.BeginBinaryImport(\"COPY t (a) FROM STDIN (FORMAT BINARY)\"); //!")),
     "fixed")

# N. The second review: a clean verdict only where the reading shows it (each rule with a twin that stays clean)
# N1. The closed world needs proof
_FILTER = ("    private sealed class Filter\n    {\n        public string Status { get; set; } = \"open\";\n"
           "        public string Where() => \"Status = '\" + Status + \"'\";\n    }\n")
case("deserialised_private_type_members_request",
     ctl(_FILTER + A % ("string q", "        var f = System.Text.Json.JsonSerializer.Deserialize<Filter>(q)!;\n"
                                    "        var c = new SqlCommand(\"SELECT 1 WHERE \" + f.Where()); //!")), "request")
case("generic_helper_deserialises_a_type_parameter_request",       # (T: whatever callers choose)
     ctl(_FILTER + "    private static T Load<T>(string s) => System.Text.Json.JsonSerializer.Deserialize<T>(s)!;\n" +
         A % ("string q", "        var f = Load<Filter>(q);\n"
                          "        var c = new SqlCommand(\"SELECT 1 WHERE \" + f.Where()); //!")), "request")
case("second_type_argument_deserialised_request",
     ctl(_FILTER + A % ("string q", "        var d = System.Text.Json.JsonSerializer.Deserialize<Dictionary<int, Filter>>(q)!;\n"
                                    "        foreach (var f in d.Values)\n"
                                    "            _ = new SqlCommand(\"SELECT 1 WHERE \" + f.Where()); //!")), "request")
case("private_type_built_only_in_the_file_fixed",
     ctl(_FILTER + A % ("string q", "        var f = new Filter();\n"
                                    "        var c = new SqlCommand(\"SELECT 1 WHERE \" + f.Where()); //!")), "fixed")
_JOB = ("    private sealed class Job\n    {\n        private readonly string _t;\n"
        "        public Job(string t) { _t = t; }\n        public string Text() => \"DELETE FROM \" + _t;\n    }\n")
case("activator_arguments_reach_the_constructor_request",
     ctl(_JOB + A % ("string q", "        var j = (Job)Activator.CreateInstance(typeof(Job), q)!;\n"
                                 "        var c = new SqlCommand(j.Text()); //!")), "request")
case("constructor_called_only_in_the_file_fixed",
     ctl(_JOB + A % ("string q", "        var j = new Job(\"Logs\");\n        var c = new SqlCommand(j.Text()); //!")),
     "fixed")
_REPORTS = ("public static class Reports\n{\n    public static object? Home() => ByTitle(\"index\");\n"
            "    private static object? ByTitle(string t)\n    {\n"
            "        var c = new SqlCommand(\"SELECT 1 WHERE T = '\" + t + \"'\"); //!\n        return c;\n    }\n")
case("reflection_invokes_a_private_method_request",
     ctl(A % ("string kind, string q", "        var m = typeof(Reports).GetMethod(\"By\" + kind, "
                                       "System.Reflection.BindingFlags.NonPublic | "
                                       "System.Reflection.BindingFlags.Static);\n"
                                       "        m?.Invoke(null, new object[] { q });"),
         _REPORTS + "}\n"), "request")
case("private_method_no_reflection_fixed",
     ctl(A % ("string q", "        Reports.Home();"), _REPORTS + "}\n"), "fixed")
case("bound_model_method_reads_request",
     ctl(A % ("[FromBody] Paging p", "        var c = new SqlCommand(\"SELECT 1 \" + p.Order()); //!"),
         "public sealed class Paging\n{\n    public string Sort { get; set; } = \"Id\";\n"
         "    public string Order() => \"ORDER BY \" + Sort;\n}\n"), "request")
case("model_type_not_an_entry_point_private_fixed",
     ctl("    private sealed class Paging\n    {\n        public string Sort { get; private set; } = \"Id\";\n"
         "        public string Order() => \"ORDER BY \" + Sort;\n    }\n" +
         A % ("string q", "        var c = new SqlCommand(\"SELECT 1 \" + new Paging().Order()); //!")), "fixed")
_SKU = ("file sealed class Sku\n{\n    public string Name { get; private init; } = \"\";\n"
        "    public static bool TryParse(string? value, out Sku result)\n    {\n"
        "        var c = new SqlCommand(\"SELECT 1 WHERE S = '\" + value + \"'\"); //!\n"
        "        result = new Sku();\n        return true;\n    }\n}\n")
case("tryparse_of_an_entry_parameter_type_request",
     minimal("app.MapGet(\"/p/{sku}\", (Sku sku) => sku.Name);", _SKU), "request")
case("tryparse_called_only_in_the_file_fixed",
     minimal("app.MapGet(\"/p\", () => Sku.TryParse(\"A-100\", out var s) ? s.Name : \"\");", _SKU), "fixed")
case("public_static_field_unknown",
     ctl(A % ("string q", "        var c = new SqlCommand(\"SELECT 1 ORDER BY \" + Defaults.OrderBy); //!"),
         "public static class Defaults { public static string OrderBy = \"Id\"; }\n"), "unknown")
case("public_static_readonly_text_fixed",
     ctl(A % ("string q", "        var c = new SqlCommand(\"SELECT 1 ORDER BY \" + Defaults.OrderBy); //!"),
         "public static class Defaults { public static readonly string OrderBy = \"Id\"; }\n"), "fixed")
case("private_static_field_fixed",
     ctl("    private static string _order = \"Id\";\n" +
         A % ("string q", "        var c = new SqlCommand(\"SELECT 1 ORDER BY \" + _order); //!")), "fixed")
case("public_instance_field_of_a_public_type_unknown",
     "using Microsoft.Data.SqlClient;\npublic class Options\n{\n    public string Table = \"Orders\";\n"
     "    public object Count() => new SqlCommand(\"SELECT COUNT(*) FROM \" + Table); //!\n}\n", "unknown")
case("readonly_instance_field_fixed",
     "using Microsoft.Data.SqlClient;\npublic class Options\n{\n    public readonly string Table = \"Orders\";\n"
     "    public object Count() => new SqlCommand(\"SELECT COUNT(*) FROM \" + Table); //!\n}\n", "fixed")
case("virtual_property_of_an_unsealed_type_unknown",
     "using Microsoft.Data.SqlClient;\npublic class Repo\n{\n    protected virtual string Table => \"Orders\";\n"
     "    public object Count() => new SqlCommand(\"SELECT COUNT(*) FROM \" + Table); //!\n}\n", "unknown")
case("property_of_a_sealed_type_fixed",
     "using Microsoft.Data.SqlClient;\npublic sealed class Repo\n{\n    private string Table => \"Orders\";\n"
     "    public object Count() => new SqlCommand(\"SELECT COUNT(*) FROM \" + Table); //!\n}\n", "fixed")
case("virtual_method_of_an_unsealed_type_unknown",
     "using Microsoft.Data.SqlClient;\npublic class Audit\n{\n    protected virtual string Filter() => \"L >= 3\";\n"
     "    public object Latest() => new SqlCommand(\"SELECT 1 WHERE \" + Filter()); //!\n}\n", "unknown")
case("method_of_a_sealed_type_fixed",
     "using Microsoft.Data.SqlClient;\npublic sealed class Audit\n{\n    private string Filter() => \"L >= 3\";\n"
     "    public object Latest() => new SqlCommand(\"SELECT 1 WHERE \" + Filter()); //!\n}\n", "fixed")
# N2. A user-defined operator is a call of its body
case("user_operator_joins_request_text",
     ctl(A % ("string q", "        var w = Where.Of(\"a = 1\") & Where.Of(q);\n"
                          "        var c = new SqlCommand(\"SELECT 1 WHERE \" + w.Sql); //!"),
         "public sealed class Where\n{\n    public string Sql { get; }\n    private Where(string s) { Sql = s; }\n"
         "    public static Where Of(string s) => new Where(s);\n"
         "    public static Where operator &(Where a, Where b) => new Where(a.Sql + \" AND \" + b.Sql);\n}\n"),
     "request")
case("operator_on_numbers_stays_arithmetic",
     ctl(A % ("int q", "        var c = new SqlCommand(\"SELECT 1 WHERE N = \" + (q & 7)); //!")), "sanitised")
# N3. SQL that runs a value
case("sp_executesql_as_a_stored_procedure_request",
     ctl(A % ("string q", "        var c = new SqlCommand(\"sp_executesql\"); //!\n"
                          "        c.CommandType = System.Data.CommandType.StoredProcedure;\n"
                          "        c.Parameters.AddWithValue(\"@stmt\", \"SELECT * FROM T WHERE \" + q);\n"
                          "        c.ExecuteNonQuery();")), "request")
case("sp_prepexec_statement_value_request",
     ctl(A % ("string q", "        var c = new SqlCommand(\"DECLARE @h int; EXEC sp_prepexec @h OUTPUT, N'@p int', @s, 1\");"
                          " //!\n        c.Parameters.AddWithValue(\"@s\", \"SELECT * FROM T WHERE N = '\" + q + \"'\");\n"
                          "        c.ExecuteNonQuery();")), "request")
case("exec_of_a_procedure_out_of_sight_bound",      # (a body only in the database: a limitation)
     ctl(A % ("string q", "        var c = new SqlCommand(\"EXEC dbo.Archive @s\"); //!\n"
                          "        c.Parameters.AddWithValue(\"@s\", q);\n        c.ExecuteNonQuery();")), "bound")
case("plain_stored_procedure_bound_values_bound",
     ctl(A % ("string q", "        var c = new SqlCommand(\"dbo.GetOrders\"); //!\n"
                          "        c.CommandType = System.Data.CommandType.StoredProcedure;\n"
                          "        c.Parameters.AddWithValue(\"@customer\", q);\n        c.ExecuteNonQuery();")),
     "bound")
# N4. The environment, in every form
case("environment_object_initializer_request",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"git\") { Environment = { [\"GIT_SSH_COMMAND\"] = "
                          "\"ssh \" + q } };\n        p.ArgumentList.Add(\"fetch\");\n        Process.Start(p); //!")),
     "request")
case("environment_object_initializer_fixed_bound",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"git\") { Environment = { [\"GIT_SSH_COMMAND\"] = "
                          "\"ssh -i key\" } };\n        p.ArgumentList.Add(\"fetch\");\n        Process.Start(p); //!")),
     "bound")
# N5. Programs: names read as the system reads them, standard input, the shell's working directory
case("quoted_program_name_is_bash_request",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\" \\\"C:\\\\Git\\\\bin\\\\BASH.EXE\\\" \");\n"
                          "        p.ArgumentList.Add(\"-c\");\n        p.ArgumentList.Add(q); //!")), "request")
case("quoted_program_name_script_file_bound",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\" \\\"C:\\\\Git\\\\bin\\\\BASH.EXE\\\" \");\n"
                          "        p.ArgumentList.Add(\"deploy.sh\");\n        p.ArgumentList.Add(q); //!")), "bound")
case("commands_on_standard_input_request",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"sqlite3\") { RedirectStandardInput = true };\n"
                          "        p.ArgumentList.Add(\"/data/app.db\");\n        using var pr = Process.Start(p)!;\n"
                          "        pr.StandardInput.WriteLine(\"SELECT * FROM \" + q + \";\"); //!")), "request")
case("fixed_commands_on_standard_input_fixed",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"sqlite3\") { RedirectStandardInput = true };\n"
                          "        p.ArgumentList.Add(\"/data/app.db\");\n        using var pr = Process.Start(p)!;\n"
                          "        pr.StandardInput.WriteLine(\"SELECT 1;\"); //!")), "fixed")
case("standard_input_kept_in_a_variable_unknown",      # (what is written to it is not followed)
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"sqlite3\") { RedirectStandardInput = true };\n"
                          "        p.ArgumentList.Add(\"/data/app.db\");\n        using var pr = Process.Start(p)!; //!\n"
                          "        var w = pr.StandardInput;\n        w.WriteLine(\"SELECT * FROM \" + q + \";\");")),
     "unknown")
case("standard_input_kept_for_a_program_that_runs_none_of_it_bound",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"git\") { RedirectStandardInput = true };\n"
                          "        p.ArgumentList.Add(\"hash-object\");\n        p.ArgumentList.Add(\"--stdin\");\n"
                          "        using var pr = Process.Start(p)!; //!\n"
                          "        var w = pr.StandardInput;\n        w.Write(q);")), "bound")
case("shell_execute_working_directory_request",
     ctl(A % ("string q", "        var p = new ProcessStartInfo { FileName = \"convert.exe\", UseShellExecute = true,"
                          " WorkingDirectory = q };\n        using var pr = Process.Start(p)!; //!")), "request")
case("shell_execute_rooted_program_fixed",
     ctl(A % ("string q", "        var p = new ProcessStartInfo { FileName = @\"C:\\tools\\convert.exe\", "
                          "UseShellExecute = true, WorkingDirectory = q };\n"
                          "        using var pr = Process.Start(p)!; //!")), "fixed")
case("git_config_value_is_a_command_line_request",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"git\");\n        p.ArgumentList.Add(\"-c\");\n"
                          "        p.ArgumentList.Add(\"core.sshCommand=ssh -i \" + q); //!")), "request")
case("git_config_value_fixed_bound",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"git\");\n        p.ArgumentList.Add(\"-c\");\n"
                          "        p.ArgumentList.Add(\"core.sshCommand=ssh -i key\");\n"
                          "        p.ArgumentList.Add(\"fetch\");\n        p.ArgumentList.Add(\"--\");\n"
                          "        p.ArgumentList.Add(q); //!")), "bound")
case("sh_c_positional_parameter_to_ssh_request",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"/bin/sh\");\n        p.ArgumentList.Add(\"-c\");\n"
                          "        p.ArgumentList.Add(\"ssh -o BatchMode=yes \\\"$1\\\" uptime\");\n"
                          "        p.ArgumentList.Add(\"sh\");\n        p.ArgumentList.Add(q); //!")), "request")
case("sh_c_positional_parameter_to_a_data_program_bound",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"/bin/sh\");\n        p.ArgumentList.Add(\"-c\");\n"
                          "        p.ArgumentList.Add(\"grep -c -- \\\"$1\\\" /var/log/app.log\");\n"
                          "        p.ArgumentList.Add(\"sh\");\n        p.ArgumentList.Add(q); //!")), "bound")
# N6. An option a value may become
case("tar_member_may_be_an_option_request",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"tar\");\n        p.ArgumentList.Add(\"-czf\");\n"
                          "        p.ArgumentList.Add(\"/srv/out.tgz\");\n        p.ArgumentList.Add(q); //!")), "request")
case("tar_member_after_dashdash_bound",
     ctl(A % ("string q", "        var p = new ProcessStartInfo(\"tar\");\n        p.ArgumentList.Add(\"-czf\");\n"
                          "        p.ArgumentList.Add(\"/srv/out.tgz\");\n        p.ArgumentList.Add(\"--\");\n"
                          "        p.ArgumentList.Add(q); //!")), "bound")
case("git_argument_never_begins_with_a_dash_bound",
     ctl(A % ("uint q", "        var p = new ProcessStartInfo(\"git\");\n        p.ArgumentList.Add(\"log\");\n"
                        "        p.ArgumentList.Add(\"-n\");\n        p.ArgumentList.Add(q.ToString()); //!")),
     "sanitised")
# N7. #if symbols in the whole identifier grammar
case("unicode_symbol_leaves_the_check_out_request",
     ctl(A % ("string q", "#if !\u00dcBERSPRINGEN\n        if (!Regex.IsMatch(q, \"^[a-z]+\\\\z\")) return;\n#endif\n"
                          "        var c = new SqlCommand(\"SELECT \" + q); //!")), "request")
case("unicode_symbol_check_in_both_arms_sanitised",
     ctl(A % ("string q", "#if !\u00dcBERSPRINGEN\n        if (!Regex.IsMatch(q, \"^[a-z]+\\\\z\")) return;\n#else\n"
                          "        if (!Regex.IsMatch(q, \"^[a-z]+\\\\z\")) return;\n#endif\n"
                          "        var c = new SqlCommand(\"SELECT \" + q); //!")), "sanitised")
# N8. A call of a [Conditional] method may be absent
_GUARD = ("    {0}private static void Require(string s)\n    {{\n"
          "        if (!Regex.IsMatch(s, \"^[a-z]+\\\\z\")) throw new ArgumentException(s);\n    }}\n")
case("conditional_check_proves_nothing_request",
     ctl(_GUARD.format("[System.Diagnostics.Conditional(\"DEBUG\")]\n    ") +
         A % ("string q", "        Require(q);\n        var c = new SqlCommand(\"SELECT \" + q); //!")), "request")
case("unconditional_check_proves_sanitised",
     ctl(_GUARD.format("") + A % ("string q", "        Require(q);\n        var c = new SqlCommand(\"SELECT \" + q); //!")),
     "sanitised")
# N9. Numbers that may be negative; culture
case("uint_cast_to_int_after_a_dash_request",
     ctl(A % ("uint q", "        var c = new SqlCommand(\"SELECT 1 WHERE V = 'Latest-\" + (int)q + \"' AND O = 1\"); //!")),
     "request")
case("uint_after_a_dash_sanitised",
     ctl(A % ("uint q", "        var c = new SqlCommand(\"SELECT 1 WHERE V = 'Latest-\" + q + \"' AND O = 1\"); //!")),
     "sanitised")
case("decimal_trailing_sign_before_a_dash_request",
     ctl(A % ("string q", "        if (!decimal.TryParse(q, out _)) return;\n"
                          "        var c = new SqlCommand(\"SELECT 1 WHERE P < \" + q + \"-1 AND O = 1\"); //!")),
     "request")
case("culture_from_the_request_request",
     ctl(A % ("double q", "        System.Globalization.CultureInfo.CurrentCulture = new System.Globalization.CultureInfo"
                          "(Request.Cookies[\"lang\"]!);\n"
                          "        var c = new SqlCommand(\"SELECT 1 WHERE P < \" + q.ToString()); //!")), "request")
case("invariant_culture_sanitised",
     ctl(A % ("double q", "        System.Globalization.CultureInfo.CurrentCulture = new System.Globalization.CultureInfo"
                          "(Request.Cookies[\"lang\"]!);\n"
                          "        var c = new SqlCommand(\"SELECT 1 WHERE P < \" + "
                          "q.ToString(System.Globalization.CultureInfo.InvariantCulture)); //!")), "sanitised")
# N10. Interpolation runs TryFormat when the type has it
_NAME = ("public readonly struct Name : ISpanFormattable\n{{\n    private readonly string _v;\n"
         "    public Name(string v) {{ _v = v; }}\n"
         "    public override string ToString() => Regex.IsMatch(_v, \"^[a-z]+\\\\z\") ? _v : \"x\";\n"
         "    public string ToString(string? f, IFormatProvider? p) => ToString();\n"
         "{0}}}\n")
_TRYFORMAT = ("    public bool TryFormat(Span<char> d, out int n, ReadOnlySpan<char> f, IFormatProvider? p)\n"
              "    {\n        n = _v.Length;\n        return _v.AsSpan().TryCopyTo(d);\n    }\n")
case("interpolation_runs_tryformat_request",
     ctl(A % ("string q", "        var c = new SqlCommand($\"SELECT 1 WHERE N = '{new Name(q)}'\"); //!"),
         _NAME.format(_TRYFORMAT)), "request")
# N11. Sinks the reading did not know
case("powershell_add_script_request",
     "using System.Management.Automation;\n" +
     ctl(A % ("string q", "        using var ps = PowerShell.Create();\n        ps.AddScript(\"Get-Item \" + q); //!")),
     "request")
case("powershell_add_script_fixed",
     "using System.Management.Automation;\n" +
     ctl(A % ("string q", "        using var ps = PowerShell.Create();\n        ps.AddScript(\"Get-Date\"); //!")),
     "fixed")
case("visual_basic_shell_request",
     "using Microsoft.VisualBasic;\n" +
     ctl(A % ("string q", "        Interaction.Shell(\"C:\\\\tools\\\\\" + q); //!")), "request")
case("csharp_script_evaluate_request",
     "using Microsoft.CodeAnalysis.CSharp.Scripting;\n" +
     ctl(A % ("string q", "        var r = CSharpScript.EvaluateAsync(\"1 + \" + q); //!")), "request")
case("csharp_script_evaluate_fixed_text_unknown",     # (no reader of script text: what it reads is not shown)
     "using Microsoft.CodeAnalysis.CSharp.Scripting;\n" +
     ctl(A % ("string q", "        var r = CSharpScript.EvaluateAsync(\"1 + 2\"); //!")), "unknown")


class CaseTests(unittest.TestCase):
    """One test per case: the worst verdict at each marked line."""


def _make(name, src, expected):
    def test(self):
        r = analyse(src, "Case.cs")
        self.assertTrue(r.analysed, r.reason)
        lines = marks(src)
        self.assertEqual(len(lines), len(expected), "marks and expectations differ")
        got = [worst_at(r, ln) for ln in lines]
        want = [("none" if e in (None, "none") else e) for e in expected]
        self.assertEqual(got, want, "\n".join("%d %s %s %s" % (s.line, s.kind, s.callee, s.verdict)
                                              for s in r.sinks))
    test.__name__ = "test_" + name
    return test


for _name, _src, _exp in CASES:
    assert not hasattr(CaseTests, "test_" + _name), _name
    setattr(CaseTests, "test_" + _name, _make(_name, _src, _exp))


# The inputs of the first C# review (tests/fixtures/flow/reviewcs1, named .txt: nothing builds them), kept as data.
# expected.tsv pins what the reader says of each call in each; findings.tsv holds the line of each finding, what
# it should be, and for those left alone the reason.
REVIEWCS1 = os.path.join(ROOT, "tests", "fixtures", "flow", "reviewcs1")


def _review_rows(name):
    with open(os.path.join(REVIEWCS1, name), encoding="utf-8") as fh:
        return [ln.rstrip("\n").split("\t") for ln in fh if ln.strip() and not ln.startswith("#")]


def _review_read(name):
    with open(os.path.join(REVIEWCS1, name), "rb") as fh:
        return analyse_cs(fh.read(), name[:-4])


class ReviewOneInputs(unittest.TestCase):

    def test_every_review_input_is_read_as_recorded(self):
        want = {}
        for row in _review_rows("expected.tsv"):
            want.setdefault(row[0], []).append(tuple(row[1:]))
        names = sorted(n for n in os.listdir(REVIEWCS1) if not n.endswith(".tsv"))
        self.assertEqual(sorted(want), names)
        self.assertEqual(len(names), 204)
        for name in names:
            res = _review_read(name)
            if not res.analysed:
                have = [("not analysed",)]
            elif not res.sinks:
                have = [("-",)]
            else:
                have = [(str(s.line), s.kind, s.verdict, s.confidence, s.why or "") for s in res.sinks]
            self.assertEqual(have, want[name], name)

    def test_each_finding_has_the_verdict_the_review_gives(self):
        rows = _review_rows("findings.tsv")
        self.assertEqual(len(rows), 62)
        left = []
        for fid, name, line, want, *why in rows:
            self.assertEqual(want, "R")
            have = worst_at(_review_read(name), int(line))
            if why and why[0]:
                left.append((fid, have))
                continue
            self.assertEqual(have, "request", (fid, name))
        # left: two with no entry point in sight and three whose program a helper changes read as not known; one
        # (an extension method in another file of the namespace) one file cannot see
        self.assertEqual(sorted(left), [("a034", "unknown"), ("a046", "unknown"), ("c007", "bound"),
                                        ("d014", "unknown"), ("d016", "unknown"), ("d017", "unknown")])


# The inputs of the second C# review (tests/fixtures/flow/reviewcs2), kept as data the same way. Every finding is a
# call the review showed request text (or code out of sight) reaches: none may read cleaner than it should be.
REVIEWCS2 = os.path.join(ROOT, "tests", "fixtures", "flow", "reviewcs2")


def _review2_rows(name):
    with open(os.path.join(REVIEWCS2, name), encoding="utf-8") as fh:
        return [ln.rstrip("\n").split("\t") for ln in fh if ln.strip() and not ln.startswith("#")]


def _review2_read(name):
    with open(os.path.join(REVIEWCS2, name), "rb") as fh:
        return analyse_cs(fh.read(), name[:-4])


class ReviewTwoInputs(unittest.TestCase):

    def test_every_review_input_is_read_as_recorded(self):
        want = {}
        for row in _review2_rows("expected.tsv"):
            want.setdefault(row[0], []).append(tuple(row[1:]))
        names = sorted(n for n in os.listdir(REVIEWCS2) if not n.endswith(".tsv"))
        self.assertEqual(sorted(want), names)
        self.assertEqual(len(names), 228)
        for name in names:
            res = _review2_read(name)
            if not res.analysed:
                have = [("not analysed",)]
            elif not res.sinks:
                have = [("-",)]
            else:
                have = [(str(s.line), s.kind, s.verdict, s.confidence, s.why or "") for s in res.sinks]
            self.assertEqual(have, want[name], name)

    def test_each_finding_has_the_verdict_the_review_gives(self):
        rows = _review2_rows("findings.tsv")
        self.assertEqual(len(rows), 91)
        self.assertEqual(len(set(r[0] for r in rows)), 91)
        for fid, name, line, kind, want, *why in rows:
            res = _review2_read(name)
            have = worst_at(res, int(line))
            self.assertIn(kind, [s.kind for s in res.sinks if s.line == int(line)], (fid, name))
            if want == "R":
                self.assertEqual(have, "request", (fid, name))
            else:
                self.assertEqual(want, "U")
                self.assertIn(have, ("request", "unknown"), (fid, name))


class UnboundMemberTests(unittest.TestCase):
    """A call the parser leaves unbound on a receiver whose type it knows (as when an argument needs a conversion
    it does not make) is still the extension method a `using` brings, when that method extends the receiver's
    type: the sink is never lost."""

    NAMES = frozenset(("FromSqlRaw", "ExecuteSqlRaw", "FromSqlInterpolated", "FromSql", "Query", "Execute"))

    def unbound(self, src):
        orig = jh_cslower.cs.scopes
        dropped = []

        def scopes(tree, facts):
            root = orig(tree, facts)
            for n in jh_cslower.cs.walk(tree):
                if n.kind == "IdentifierName" and n.identifier is not None and n.identifier.value in self.NAMES \
                        and n.binding is not None:
                    n.binding = None
                    dropped.append(n.identifier.value)
            return root
        with mock.patch.object(jh_cslower.cs, "scopes", scopes):
            r = analyse(src, "Case.cs")
        self.assertTrue(r.analysed, r.reason)
        if "FromSqlInterpolated" not in src and "StringBuilder()" not in src:
            self.assertTrue(dropped, "nothing was left unbound: the case tests nothing")
        return [worst_at(r, ln) for ln in marks(src)]

    def test_raw_on_known_dbset(self):
        src = ctl(EFF + A % ("string q", "        var r = _bin.Widgets.FromSqlRaw(\"SELECT \" + q); //!"), EFD)
        self.assertEqual(self.unbound(src), ["request"])

    def test_raw_on_known_facade(self):
        src = ctl(EFF + A % ("string q", "        _bin.Database.ExecuteSqlRaw(\"DELETE \" + q); //!"), EFD)
        self.assertEqual(self.unbound(src), ["request"])

    def test_raw_with_values_bound(self):
        src = ctl(EFF + A % ("string q", "        var r = _bin.Widgets.FromSqlRaw(\"SELECT * FROM W WHERE N = {0}\", q); //!"),
                  EFD)
        self.assertEqual(self.unbound(src), ["bound"])

    def test_interpolated_literal_on_known_dbset(self):
        src = ctl(EFF + A % ("string q", "        var r = _bin.Widgets.FromSqlInterpolated($\"SELECT {q}\"); //!"), EFD)
        self.assertEqual(self.unbound(src), ["bound"])

    def test_interpolated_literal_not_bound_when_the_file_has_a_method_of_that_name(self):
        src = ctl(EFF + A % ("string q", "        var r = _bin.Widgets.FromSqlInterpolated($\"SELECT {q}\"); //!"),
                  EFD + "public class Other { public void FromSqlInterpolated(string s) { } }\n")
        self.assertEqual(self.unbound(src), ["unknown"])

    def test_interpolated_literal_not_bound_when_a_using_is_out_of_sight(self):
        # (a namespace neither the facts nor the file hold may bring an extension of that name taking text)
        src = ctl(EFF + A % ("string q", "        var r = _bin.Widgets.FromSqlInterpolated($\"SELECT {q}\"); //!"),
                  EFD).replace("using Dapper;\n", "using Dapper;\nusing Vendor.Extras;\n")
        self.assertEqual(self.unbound(src), ["unknown"])

    def test_interpolated_on_open_receiver_not_bound(self):
        src = ctl(A % ("string q", "        var db = Factory.Make();\n"
                                   "        var r = db.Items.FromSqlInterpolated($\"SELECT {q}\"); //!"))
        self.assertEqual(self.unbound(src), ["unknown"])

    def test_dapper_on_known_connection(self):
        src = ctl(A % ("string q", "        using var conn = new SqlConnection(\"x\");\n"
                                   "        var r = conn.Query<int>(\"SELECT \" + q); //!\n"
                                   "        conn.Execute(\"DELETE FROM t WHERE a = @a\", new { a = q }); //!"))
        self.assertEqual(self.unbound(src), ["request", "bound"])

    def test_receiver_of_a_type_the_method_does_not_extend(self):
        # (a known type the extension cannot take: not that method, and not a sink)
        src = ctl(A % ("string q", "        var sb = new StringBuilder();\n        sb.FromSqlRaw(\"SELECT \" + q); //!"))
        self.assertEqual(self.unbound(src), ["none"])


class ShapeTests(unittest.TestCase):
    """The result's shape, the branches, the set-aside list, the bounds."""

    def test_dispatch_by_extension(self):
        src = ctl(A % ("string q", "        var c = new SqlCommand(\"SELECT \" + q);"))
        self.assertEqual(analyse(src, "a.CS").sinks[0].verdict, "request")
        self.assertEqual(analyse_cs(src, "a.cs").sinks[0].verdict, "request")

    def test_result_fields(self):
        src = ctl(A % ("string q", "        var c = new SqlCommand(\"SELECT \" + q);"))
        d = analyse(src, "a.cs").as_dict()
        for key in ("analysed", "reason", "sinks", "set_aside", "branches"):
            self.assertIn(key, d)
        s = d["sinks"][0]
        for key in ("kind", "line", "end_line", "callee", "verdict"):
            self.assertIn(key, s)
        self.assertEqual(s["callee"], "Microsoft.Data.SqlClient.SqlCommand")

    def test_callee_has_no_internal_suffix(self):
        src = ctl(A % ("string q", "        Process.Start(\"git\", new[] { \"log\", q });"))
        self.assertEqual(analyse(src, "a.cs").sinks[0].callee, "System.Diagnostics.Process.Start")

    def test_bytes_and_bom(self):
        src = ctl(A % ("string q", "        var c = new SqlCommand(\"SELECT \" + q);"))
        r = analyse(b"\xef\xbb\xbf" + src.encode("utf-8"), "a.cs")
        self.assertEqual([s.verdict for s in r.sinks], ["request"])
        line = [i + 1 for i, ln in enumerate(src.split("\n")) if "new SqlCommand(" in ln][0]
        self.assertEqual(r.sinks[0].line, line)

    def test_not_utf8(self):
        r = analyse(b"\xff\xfe\x00class", "a.cs")
        self.assertFalse(r.analysed)

    def test_branch_named_when_it_differs(self):
        src = ctl(A % ("string q", "#if DEBUG\n        var t = \"SELECT \" + q;\n#else\n        var t = \"SELECT 1\";\n"
                                   "#endif\n        var c = new SqlCommand(t);"))
        r = analyse(src, "a.cs")
        self.assertEqual(len(r.sinks), 1)
        self.assertEqual(r.sinks[0].verdict, "request")
        self.assertIn("DEBUG", r.sinks[0].branch)
        self.assertEqual(r.branches, 2)

    def test_branch_not_named_when_default_is_worst(self):
        src = ctl(A % ("string q", "#if DEBUG\n        var t = \"SELECT 1\";\n#else\n        var t = \"SELECT \" + q;\n"
                                   "#endif\n        var c = new SqlCommand(t);"))
        r = analyse(src, "a.cs")
        self.assertEqual(r.sinks[0].verdict, "request")
        self.assertIsNone(r.sinks[0].branch)

    def test_branch_with_code_left_out_named(self):
        src = ctl(A % ("string q", "#if !STRICT\n        if (!Regex.IsMatch(q, \"^[a-z]+\\\\z\")) return;\n#endif\n"
                                   "        var c = new SqlCommand(\"SELECT \" + q);"))
        r = analyse(src, "a.cs")
        self.assertEqual(r.sinks[0].verdict, "request")
        self.assertIn("STRICT", r.sinks[0].branch)
        self.assertIn("left out", r.sinks[0].branch)
        self.assertEqual(r.branches, 2)

    def test_symbols_past_the_bound_are_set_aside(self):
        conds = "".join("#if S%d\n        q = q.Trim();\n#endif\n" % i for i in range(jh_flow.CS_SYMBOLS_MAX + 1))
        r_src = ctl(A % ("string q", conds + "        var c = new SqlCommand(\"SELECT \" + q);"))
        r = analyse(r_src, "a.cs")
        self.assertTrue(r.analysed)
        aside = [x[0] for x in r.set_aside if x[2] == "an #if combination not read"]
        last = [i + 1 for i, ln in enumerate(r_src.split("\n")) if ln.startswith("#if S%d" % jh_flow.CS_SYMBOLS_MAX)]
        self.assertIn(last[0], aside)
        self.assertLessEqual(r.branches, jh_flow.CS_READINGS_MAX)

    def test_each_sink_once_per_place(self):
        src = ctl(A % ("string q", "#if DEBUG\n        var t = \"a\";\n#else\n        var t = \"b\";\n#endif\n"
                                   "        var c = new SqlCommand(t);"))
        r = analyse(src, "a.cs")
        self.assertEqual(len(r.sinks), 1)

    def test_unread_code_is_listed(self):
        src = ctl(A % ("string q", "        goto done;\n        done:\n        var c = new SqlCommand(\"SELECT \" + q);"))
        r = analyse(src, "a.cs")
        self.assertTrue(r.analysed)
        self.assertTrue(r.set_aside, "goto should be set aside")
        self.assertIn("set aside", r.reason)
        self.assertEqual(r.unread, len(r.set_aside))

    def test_nothing_found_with_unread_says_so(self):
        src = USINGS + "public class K\n{\n    public void M()\n    {\n        goto x;\n        x:\n        return;\n    }\n}\n"
        r = analyse(src, "a.cs")
        self.assertEqual(r.sinks, [])
        self.assertNotEqual(r.reason, "")

    def test_clean_file_has_no_reason(self):
        src = ctl(A % ("string q", "        var c = new SqlCommand(\"SELECT 1\");"))
        r = analyse(src, "a.cs")
        self.assertEqual(r.reason, "")
        self.assertEqual(r.set_aside, [])

    def test_lowered_module_checks(self):
        src = ctl(A % ("string q", "        var sb = new StringBuilder();\n        sb.Append(q);\n"
                                   "        var c = new SqlCommand(sb.ToString());"))
        m = jh_cslower.lower(src, "a.cs")
        self.assertEqual(jh_ir.check(m), [])

    def test_lowered_dev_like_shapes_check(self):
        for name, src, _exp in CASES[::7]:
            m = jh_cslower.lower(src, "a.cs")
            self.assertEqual(jh_ir.check(m), [], name)

    def test_empty_and_garbage_never_raise(self):
        for src in ("", "class", "{{{{", "public class A { void M( { }", "#if\n#endif", "\x00\x01"):
            r = analyse(src, "a.cs")
            self.assertIsNotNone(r)

    def test_over_byte_limit(self):
        r = analyse("// " + "x" * (jh_flow.MAX_BYTES + 10), "a.cs")
        self.assertFalse(r.analysed)
        self.assertIn("limit", r.reason)

    def test_text_line_points_at_text(self):
        src = ctl(A % ("string q", "        var c = new SqlCommand(\n            \"SELECT \" + q);"))
        r = analyse(src, "a.cs")
        s = r.sinks[0]
        self.assertEqual(s.text_line, s.line + 1)

    def test_multi_line_call_reported_at_type_name(self):
        src = ctl(A % ("string q", "        var c = new SqlCommand(\n            \"SELECT \" + q,\n            null);"))
        r = analyse(src, "a.cs")
        line = [i + 1 for i, ln in enumerate(src.split("\n")) if "new SqlCommand(" in ln][0]
        self.assertEqual(r.sinks[0].line, line)

    def test_parameter_entry_for_unknown(self):
        src = USINGS + "public class K\n{\n    public void Run(string t) { var c = new SqlCommand(t); }\n}\n"
        r = analyse(src, "a.cs")
        self.assertEqual(r.sinks[0].verdict, "unknown")
        self.assertEqual(r.sinks[0].because[0]["why"], "parameter")
        self.assertEqual(r.sinks[0].because[0]["param"], "t")

    def test_facts_loaded_once(self):
        a = jh_cslower.library_facts()
        b = jh_cslower.library_facts()
        self.assertIs(a, b)
        # the compressed facts are there and whole: without them only the file's own names bind
        self.assertIsNotNone(a)
        self.assertEqual(len(a.types), 8960)
        self.assertIn("global::System.Diagnostics.ProcessStartInfo", a.types)


if __name__ == "__main__":
    unittest.main()
