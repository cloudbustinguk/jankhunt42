# SPDX-License-Identifier: Apache-2.0
"""Which parts of a language's own library work with nothing but what they are given.

A name of a function that is put together out of constants alone stands in the file, hidden, whatever its parts went through on the way:
a heap, a queue, a parser, a date. A name that comes from a file, the network, the clock or the person at the keyboard does not stand
there. The sweep (jh_values) does not follow every function of every library, and asks here which of the two it is.

What is not named here is not known, and then nothing is said about it.
"""
from __future__ import annotations

import re

_LETTERS_RE = re.compile(r"%[-+ #0^_:EO]*[0-9]*[A-Za-z+]")          # %A, %-d, %^b
_PHP_LETTERS_RE = re.compile(r"(?<!\\)(?:\\\\)*[dDjlNSwzWFmMntLoXxYyaABgGhHisuveIOPpTZcrU]")


def asks_the_clock(said: str, php: bool = False) -> bool:
    """strftime("%A"), date("l"): is there a letter in it for which the date is put in? strftime("eval") is always the same text"""
    return (_PHP_LETTERS_RE if php else _LETTERS_RE).search(said) is not None


# methods that change nothing in what they are asked of: what they are given does not get into it
ONLY_READS = frozenset("""
    includes indexOf lastIndexOf has get at charAt charCodeAt codePointAt startsWith endsWith join find findIndex some every test match matchAll exec search localeCompare
    toString valueOf keys values entries hasOwnProperty isPrototypeOf propertyIsEnumerable slice concat filter map forEach reduce flatMap replace replaceAll split
    index count startswith endswith rfind rindex rsplit partition rpartition encode decode format strip lstrip rstrip issubset issuperset isdisjoint union intersection
    difference copy items translate ljust rjust center zfill splitlines removeprefix removesuffix most_common group
    contains offsetExists offsetexists current key valid rewind offsetGet offsetget getInfo getinfo
    include? member? key? has_key? has_value? value? fetch dig start_with? end_with? eql? equal? == != === <=> =~ casecmp casecmp? any? all? none? one? sum first last take drop
    values_at min max zip product & | - + * % each each_with_index select reject send public_send respond_to? is_a? kind_of? instance_of?""".split())
# these only say which function to call when:  target.on("a", f)
HOOKS = frozenset("on once off addListener prependListener prependOnceListener addEventListener attachEvent removeListener removeEventListener on_head on_tail".split())
ONLY_READS |= HOOKS
# functions that look at a thing, print it, copy it or hand it on: what else they are given does not get into it
ONLY_LOOK = frozenset("""
    print len repr str dump dumps pprint pformat pp info debug warning warn error critical exception log trace isinstance issubclass id hash type iter next sorted sum min max
    any all zip enumerate map filter reversed list tuple set dict frozenset bool format vars dir write writelines writerow writerows copy deepcopy send put put_nowait
    table assert stringify isArray getOwnPropertyNames getOwnPropertySymbols getOwnPropertyDescriptor getOwnPropertyDescriptors getPrototypeOf hasOwn freeze seal
    preventExtensions isFrozen isSealed isExtensible is end json inspect postMessage emit dispatchEvent structuredClone fetch setItem ownKeys from of
    puts p generate pretty_generate Array""".split()) | ONLY_READS
SQL_WAYS = frozenset("execute executemany executescript create_function create_aggregate create_window_function deserialize backup".split())
FROM_OUTSIDE = frozenset("cmdloop interact serve_forever handle_request mainloop".split())         # from here on somebody else puts something there


# -- Python ---------------------------------------------------------------------------------------------------------------------
_PY_MODULES = frozenset("""
    __future__ _thread abc annotationlib array ast asyncio argparse base64 binascii bisect builtins bz2 calendar cmath codecs collections colorsys compression concurrent
    configparser contextlib contextvars copy copyreg csv ctypes dataclasses datetime decimal difflib dis email encodings enum errno fractions functools genericpath getopt
    gettext graphlib gzip hashlib heapq hmac html inspect io ipaddress itertools json keyword lzma marshal math mimetypes mmap multiprocessing ntpath nturl2path numbers
    opcode operator optparse pathlib pickle pickletools plistlib posixpath pprint queue quopri random re reprlib sched shlex sre_compile sre_constants sre_parse stat
    statistics string stringprep struct symtable tarfile textwrap this threading time token tokenize tomllib types typing unicodedata urllib uuid weakref xml zipfile zlib
    zoneinfo cmd code logging sqlite3 Queue StringIO cStringIO cPickle ConfigParser HTMLParser htmlentitydefs urlparse sets md5 sha""".split())
_PY_ASKS = frozenset("""
    read_text read_bytes iterdir glob rglob cwd home resolve absolute expanduser stat lstat owner readlink realpath abspath expandvars getcwd today now utcnow
    recv recvfrom accept connect getresponse urlopen urlretrieve request robotparser stack currentframe getouterframes trace getsourcefile getfile uuid1 uuid4 getnode
    getrandbits randbytes SystemRandom CDLL PyDLL WinDLL OleDLL cdll windll oledll pydll pythonapi LibraryLoader find_library FileIO translation knownfiles tzname timezone
    available_timezones current_process active_children parent_process Manager Client Listener cpu_count subprocess streams open_connection start_server
    create_subprocess_exec create_subprocess_shell create_connection create_server create_datagram_endpoint connect_read_pipe getfqdn FileHandler fileConfig
    dictConfig SocketHandler RotatingFileHandler""".split())
_PY_CLOCK = frozenset(("time.time", "time.time_ns", "time.monotonic", "time.monotonic_ns", "time.perf_counter", "time.perf_counter_ns", "time.process_time", "time.thread_time"))
_PY_FILES = frozenset(("open", "parse", "iterparse", "ZipFile", "PyZipFile", "TarFile", "GzipFile", "BZ2File", "LZMAFile", "fromfile", "is_zipfile", "is_tarfile"))
_PY_OS_RE = re.compile(r"os(?:\.path)?(?:\.(?:basename|dirname|join|split|splitext|splitdrive|splitroot|normpath|normcase|commonprefix|commonpath|sep|altsep|extsep|pathsep|"
                       r"linesep|curdir|pardir|devnull|fsencode|fsdecode|fspath|strerror))?\Z")
_PY_SOCKET_RE = re.compile(r"socket(?:\.(?:inet_(?:aton|ntoa|pton|ntop)|[hn]to[hn][ls]))?\Z")
_PY_MAKERS = frozenset(("deque", "defaultdict", "local", "array", "dict", "list", "set", "bytearray", "bytes", "frozenset", "tuple", "str", "object",
                        "get_event_loop", "new_event_loop", "get_running_loop", "scheduler"))
# what these say of a function or a class of the file stands in the file: its names, its text, what it is given
PY_DECLARED = frozenset(("__code__", "__annotations__", "__defaults__", "__kwdefaults__", "__doc__", "__dict__", "__slots__", "__match_args__", "__members__", "_fields",
                         "__dataclass_fields__", "__type_params__"))
_PY_TELLS_RE = re.compile(r"builtins\.(?:vars|dir)|inspect\.(?:get\w+|signature|classify_class_attrs|formatannotation)|typing\.get_\w+|annotationlib\.\w+|dataclasses\.(?:fields|asdict|astuple)|dis\.\w+")
_PY_FRAMES_RE = re.compile(r"(?:sys\._getframe|inspect\.(?:stack|trace|currentframe)|traceback\.(?:extract|walk)_\w+)(?!.*\.f_(?:locals|globals|builtins)\b)(?:\(\).*)?")
PY_THE_ERROR = frozenset(("sys.exc_info", "sys.exception", "sys.last_exc", "sys.last_value", "traceback.format_exc", "traceback.format_exception", "traceback.format_exception_only",
                          "logging.exception"))
PY_NAMED = frozenset(("ContextVar", "getLogger", "Logger", "ModuleType", "Struct"))                # what these are given first is only a name
PY_FILLS = frozenset(("heappush", "heappushpop", "heapreplace", "insort", "insort_left", "insort_right", "setitem", "iadd", "iconcat"))         # their first argument


# the modules that ask the world, but whose constants do not: signal.SIGINT, os.sep
_PY_OTHERS = frozenset("""
    atexit cProfile curses dbm fcntl fileinput ftplib getpass glob grp http imaplib imp importlib linecache locale mailbox msvcrt netrc nntplib nt os pdb platform poplib posix
    profile pstats pty pwd pyexpat readline resource runpy secrets select selectors shelve shutil signal site smtplib socket socketserver ssl subprocess sys sysconfig syslog
    telnetlib tempfile termios timeit tkinter trace traceback tracemalloc tty turtle unittest warnings wave webbrowser winreg winsound wsgiref xmlrpc zipimport""".split())
_PY_FIXED_RE = re.compile(r"""(?x) (?:\w+\.)+ [A-Z][A-Z0-9_]*(?:v\d\w*)? | sys\.executable | os\.(?:sep|altsep|extsep|pathsep|linesep|curdir|pardir|devnull|defpath|name) | sys\.implementation(?:\.\w+)* | sys\.\w+_info(?:\.\w+)* |
    sys\.(?:maxsize|maxunicode|byteorder|platform|version|hexversion|api_version|copyright|float_repr_style|flags|\w+_module_names|abiflags|\w*prefix|platlibdir)""")


def in_python(path: str) -> bool:
    """path: how it is reached, "datetime.date.today" or "pathlib.Path().read_text" """
    first, *more = path.replace("()", "").split(".")
    if first == "sqlite3":                                         # (see _Python.leads: only what stands in memory)
        return True
    if first in ("os", "socket"):
        return (_PY_OS_RE if first == "os" else _PY_SOCKET_RE).match(path) is not None
    return first in _PY_MODULES and path not in _PY_CLOCK and _PY_ASKS.isdisjoint(more)


def is_a_py_constant(path: str) -> bool:
    """signal.SIGINT, os.sep"""
    return path.partition(".")[0] in _PY_OTHERS and _PY_FIXED_RE.fullmatch(path) is not None


def tells_of(path: str) -> bool:
    """inspect.getdoc(f), vars(A)"""
    return _PY_TELLS_RE.fullmatch(path) is not None


def tells_who_calls(path: str) -> bool:
    """inspect.stack()"""
    return _PY_FRAMES_RE.fullmatch(path) is not None


def takes_a_file(path: str) -> bool:
    """open("a"), ElementTree.parse("a"), ConfigParser().read("a"): what it gives stands in that file"""
    first, _, name = path.rpartition(".")
    return name in _PY_FILES and first not in ("ast", "string.Formatter()") or name in ("read", "readfp") and first.lower().startswith("configparser")


def makes_an_empty_one(path: str) -> bool:
    """Queue(), defaultdict(list): with nothing in it yet. (time.time() is given nothing as well, and is no such thing)"""
    name = path.rpartition(".")[2]
    return name in _PY_MAKERS or name[:1].isupper()


# -- JavaScript -----------------------------------------------------------------------------------------------------------------
JS_GLOBALS = frozenset("""
    String Array Object Number Boolean BigInt Symbol JSON Math RegExp Map Set WeakMap WeakSet WeakRef Reflect Function Error AggregateError EvalError RangeError
    ReferenceError SyntaxError TypeError URIError FinalizationRegistry Iterator Promise Proxy Intl Date Atomics
    parseInt parseFloat isNaN isFinite atob btoa escape unescape encodeURIComponent encodeURI decodeURIComponent decodeURI structuredClone
    Buffer TextDecoder TextEncoder ArrayBuffer SharedArrayBuffer DataView Int8Array Uint8Array Uint8ClampedArray Int16Array Uint16Array Int32Array Uint32Array Float16Array
    Float32Array Float64Array BigInt64Array BigUint64Array undefined NaN Infinity eval URL URLSearchParams URLPattern
    AbortController AbortSignal Blob File FileReader Headers Request Response FormData Event CustomEvent MessageEvent ErrorEvent StorageEvent EventTarget MessageChannel
    DOMParser XMLSerializer DocumentFragment Text Comment Range Option Image Audio CSS CSSStyleSheet DOMException DOMMatrix DOMPoint DOMRect ReadableStream WritableStream
    TransformStream TextDecoderStream TextEncoderStream CompressionStream DecompressionStream""".split())
_JS_MODULES = frozenset("path util url querystring string_decoder punycode events buffer assert zlib stream v8 async_hooks worker_threads timers crypto os".split())
_JS_ASKS = {first: frozenset(names.split()) for first, names in {
    "Math": "random", "Date": "now", "Intl": "supportedValuesOf", "path": "resolve relative", "url": "pathToFileURL",
    "crypto": "randomUUID getRandomValues randomBytes randomInt randomFill randomFillSync webcrypto subtle generateKeyPairSync generateKeySync generatePrimeSync"}.items()}
_JS_ONLY = {first: frozenset(names.split()) for first, names in {       # of these modules only this much works alone
    "os": "EOL constants devNull", "v8": "serialize deserialize Serializer Deserializer DefaultSerializer DefaultDeserializer",
    "async_hooks": "AsyncLocalStorage AsyncResource", "worker_threads": "MessageChannel MessagePort BroadcastChannel receiveMessageOnPort", "timers": ""}.items()}
# what the person at the keyboard, or another page, puts there: input.value. And what else can put something there: select.innerHTML = "<option>a"
JS_OF_THE_PERSON = frozenset("value valueAsNumber valueAsDate checked files selectedOptions selectedIndex dataset contentDocument contentWindow validity".split())
JS_TELLS_OF = frozenset(("Object.keys", "Object.entries", "Object.getOwnPropertyNames", "Object.getOwnPropertyDescriptors", "Object.getOwnPropertyDescriptor", "Reflect.ownKeys",
                         "Reflect.getOwnPropertyDescriptor", "String", "util.inspect"))
JS_PUTS_ANYWHERE = frozenset("""
    innerHTML outerHTML textContent innerText append appendChild prepend insertBefore replaceChildren setAttribute setAttributeNS setAttributeNode insertAdjacentHTML
    insertAdjacentText insertAdjacentElement defaultValue text add srcdoc setRangeText write""".split())
_JS_CLOCKS = frozenset(("Date", "DateTimeFormat", "NumberFormat", "Collator", "Locale", "PluralRules", "RelativeTimeFormat", "ListFormat", "Segmenter", "DurationFormat"))


def in_script(path: str) -> bool:
    """path: "Math.random", "os.EOL" (a module by its name), "document.createElement" """
    first, *more = path.replace("()", "").split(".")
    if first == "document":
        return not more or more[0][:6] == "create" or more[0] == "implementation"
    if first in _JS_ONLY:
        return not more or more[0] in _JS_ONLY[first]
    return (first in JS_GLOBALS or first in _JS_MODULES) and _JS_ASKS.get(first, frozenset()).isdisjoint(more)


JS_IS_A_CLASS = {"events": "events.EventEmitter", "stream": "stream.Stream"}                       # require("events") is EventEmitter itself


_JS_FIXED_RE = re.compile(r"""(?x)
    process\.(?:version|versions|arch|platform|pid|ppid|title|execPath|release|config|debugPort|argv0|features|exitCode|\w+Enabled)(?:\.\w+)* | http\.maxHeaderSize |
    (?:fs|os|http2?|https|tls|net|dgram|dns|child_process|cluster|constants|crypto|perf_hooks|tty|vm|zlib|worker_threads|inspector|WebSocket|EventSource|Node|NodeFilter|XMLHttpRequest|
       FileReader|\w*Event|\w+Error|DOMException|Range|CSSRule|HTML\w+Element|IDB\w+|WebGL\w+|GPU\w+|Notification|SVG\w+|XPathResult|MediaSource|PerformanceNavigation|GeolocationPositionError)
    (?:\.\w+)*\.[A-Z][A-Z0-9_]*""")


def is_a_js_constant(path: str) -> bool:
    """process.platform, fs.constants.R_OK, Node.TEXT_NODE"""
    return _JS_FIXED_RE.fullmatch(path) is not None


def module_name(name: str) -> str:
    """"" when it is none of those that work alone"""
    name = name[5:] if name.startswith("node:") else name
    return name if name in _JS_MODULES else ""


def tells_the_time(name: str) -> bool:
    """new Date(), new Intl.DateTimeFormat(): given nothing, they say when or where the program runs"""
    return name in _JS_CLOCKS


# -- PHP ------------------------------------------------------------------------------------------------------------------------
_PHP_RE = re.compile(r"""(?x)
    (?:sub)?str(?!eam_|totime|ptime|_shuffle) | array_(?!rand) | ctype_ | preg_ | json_(?!last_error) | iterator_ | grapheme_ | idn_to_ | normalizer_ | is_ | sodium_(?!crypto_\w*keygen) | openssl_(?:en|de)crypt |
    openssl_digest | gmp_(?!random) | bc(?:add|sub|mul|div|mod|pow|sqrt|comp|floor|ceil|round) | iconv(?:_str|_sub|_mime|\Z) | hash(?:_(?!file|update_file|update_stream|hmac_file)|\Z) |
    mb_(?!send_mail|http_|internal_encoding|get_info|language|detect_order|regex_encoding|substitute_character) | (?:raw)?url(?:en|de)code | (?:un)?serialize | (?:un)?pack\Z |
    gz(?:in|de)flate | gz(?:un)?compress | gz(?:en|de)code | zlib_ | inflate_ | deflate_ | xml_ | utf8_ | quoted_printable_ | convert_ | html | base64_ | base_convert | bin2 | hex2 |
    simplexml_(?!load_file) | dom_ | spl_object_ | token_(?:get_all|name)\Z | v?s?printf | [lr]?trim | wordwrap | nl2br | uc | lc(?!g) | chunk_split | strip | addc?slashes | similar_text |
    soundex | metaphone | levenshtein | (?:u|k|a|ar|kr|r|ua|uk|nat|natcase)?sort\Z | date_(?!default|sun|create) | timezone_name_from_abbr | msgfmt_ | numfmt_ | transliterator_""")
_PHP_NAMES = frozenset("""
    implode join explode chr ord range count sizeof max min abs floor ceil round intdiv fmod fdiv sqrt pow hexdec dechex bindec decbin octdec decoct intval floatval strval boolval
    stream_get_contents stream_get_line settype gettype get_debug_type number_format end reset current pos next prev key each in_array compact extract array list md5 sha1 crc32 crypt long2ip ip2long inet_pton inet_ntop
    sscanf parse_str parse_url http_build_query basename dirname pathinfo filter_var filter_var_array var_export print_r call_user_func call_user_func_array func_get_args
    func_get_arg func_num_args constant define defined function_exists method_exists class_exists property_exists get_object_vars get_class_methods get_class_vars clamp register_shutdown_function set_error_handler set_exception_handler ob_start spl_autoload_register
    count_chars version_compare highlight_string mktime gmmktime strtotime date_create date_create_immutable checkdate cal_days_in_month jdtogregorian gregoriantojd rewind fwrite fputs fgets fread
    fgetc feof ftell fseek ftruncate fputcsv fgetcsv ob_get_clean ob_start ob_get_contents ob_end_clean ob_get_flush unset isset empty eval date gmdate gmstrftime
    strftime""".split())
_PHP_ASKS = frozenset("array_rand str_shuffle is_file is_dir is_link is_readable is_writable is_writeable is_executable is_uploaded_file".split())
_PHP_CLASSES = frozenset("""
    stdclass arrayobject arrayiterator recursivearrayiterator splstack splqueue spldoublylinkedlist splheap splminheap splmaxheap splpriorityqueue splfixedarray splobjectstorage
    spltempfileobject appenditerator cachingiterator recursivecachingiterator callbackfilteriterator recursivecallbackfilteriterator emptyiterator infiniteiterator
    iteratoriterator limititerator multipleiterator norewinditerator parentiterator regexiterator recursiveregexiterator recursiveiteratoriterator recursivetreeiterator
    generator closure weakmap weakreference simplexmlelement simplexmliterator domdocument domelement domattr domtext domcdatasection domcomment domdocumentfragment domxpath
    xmlwriter xmlreader dateinterval dateperiod datetimezone numberformatter messageformatter normalizer transliterator intlchar intlbreakiterator collator gmp stringable
    exception error errorexception typeerror valueerror runtimeexception logicexception invalidargumentexception domainexception lengthexception outofrangeexception
    outofboundsexception rangeexception overflowexception underflowexception unexpectedvalueexception badfunctioncallexception badmethodcallexception arithmeticerror
    argumentcounterror unhandledmatcherror jsonexception datetime datetimeimmutable phptoken intldateformatter filteriterator recursivefilteriterator fiber
    divisionbyzeroerror assertionerror parseerror compileerror domnode domnodelist domnamednodemap domcharacterdata domdocumenttype domentity domentityreference domexception
    domimplementation domnamespacenode domnotation domprocessinginstruction reflectionfunction random\\randomizer""".split())
_PHP_OPENS = frozenset(("load", "loadhtmlfile", "open", "now"))


def in_php(name: str) -> bool:
    """A function or a class of the language"""
    low = name.lower().lstrip("\\")
    return low in _PHP_NAMES or is_a_php_class(low) or _PHP_RE.match(low) is not None and low not in _PHP_ASKS


_PHP_CONSTANT_RE = re.compile(r"""(?x) E_(?:ALL|STRICT|RECOVERABLE_ERROR|(?:(?:CORE|COMPILE|USER)_)?(?:ERROR|WARNING|PARSE|NOTICE|DEPRECATED)) | M_[A-Z0-9_]{1,9} | NAN | INF |
    PHP_(?:EOL|INT_\w+|FLOAT_\w+|VERSION(?:_\w+)?|OS(?:_FAMILY)?|MAXPATHLEN|DEBUG|ZTS|SAPI|EXTRA_VERSION|EXTENSION_DIR|SHLIB_SUFFIX|FD_SETSIZE|PREFIX|\w+DIR|MANDIR|BINARY|URL_\w+|QUERY_\w+|
         ROUND_\w+|OUTPUT_\w+|SESSION_\w+|CLI_\w+|WINDOWS_\w+|MAJOR_\w+|MINOR_\w+|RELEASE_\w+) |
    LOG_(?:EMERG|ALERT|CRIT|ERR|WARNING|NOTICE|INFO|DEBUG|KERN|USER|MAIL|DAEMON|AUTH\w*|SYSLOG|LPR|NEWS|UUCP|CRON|LOCAL\d|PID|CONS|NDELAY|ODELAY|NOWAIT|PERROR) |
    FILE_(?:USE_INCLUDE_PATH|IGNORE_NEW_LINES|SKIP_EMPTY_LINES|APPEND|NO_DEFAULT_CONTEXT|TEXT|BINARY) | (?:PATH|DIRECTORY)_SEPARATOR | DATE_(?:ATOM|COOKIE|ISO8601\w*|RFC\w+|RSS|W3C) |
    HTML_(?:SPECIALCHARS|ENTITIES) | UPLOAD_ERR_\w+ | (?:RADIXCHAR|THOUSEP|YESEXPR|YESSTR|NOEXPR|NOSTR|CRNCYSTR|CODESET|ERA) |
    (?:ABDAY|ABMON|ALT|AM|PM|ARRAY|ASSERT|CASE|CHAR|CONNECTION|COUNT|CREDITS|CRYPT|CURL[A-Z0-9]*|DAY|MON|DEBUG_BACKTRACE|DNS|DOM|DOMSTRING|D|D_T|T|ENT|ERA|EXTR|FILEINFO|FILTER|FNM|FORCE|GLOB|HASH|
       ICONV|IMAGETYPE|IMG|INFO|INI|INTL|JSON|LC|LIBXML|LOCK|MB|MHASH|MT|MYSQLI|OPENSSL|PASSWORD|PATHINFO|PCRE|PEAR|PGSQL|PKCS7|POSIX|PREG|PSFS|READLINE|SCANDIR|SEEK|SODIUM|SOAP|SORT|SQLITE3|
       STR|SUNFUNCS|TOKEN|X509|XML|ZEND|ZLIB|ZLIB_ENCODING|AF|SOCK|SOL|SO|IPPROTO|TCP|MSG|SIG|LDAP|FTP|OCI|XSL|GMP|IDNA|U|MCRYPT|SNMP)_[A-Z0-9_]+ | (?:STREAM|CURL)_\w+ | SIG[A-Z0-9]{2,6}""")


def is_a_php_constant(name: str) -> bool:
    """SORT_STRING, E_ALL: and not one that another file defines"""
    return _PHP_CONSTANT_RE.fullmatch(name.lstrip("\\")) is not None


def is_a_php_class(name: str) -> bool:
    low = name.lower().lstrip("\\")
    return low in _PHP_CLASSES or low[:4] == "dom\\"


def php_opens(method: str) -> bool:
    """$document->load("a.xml")"""
    return method.lower() in _PHP_OPENS


# a function that is called when something else happens: by whom
PHP_CALLED_FOR = {"set_error_handler": ("trigger_error", "user_error"), "set_exception_handler": ("throw",), "error_get_last": ("trigger_error", "user_error"), "ob_start": ("echo", "print"),
                  "spl_autoload_register": ("class_exists", "interface_exists", "trait_exists", "enum_exists", "is_callable", "is_a", "is_subclass_of", "spl_autoload_call")}
PHP_TELLS_OF = frozenset(("debug_backtrace", "get_defined_constants", "get_defined_functions", "get_declared_classes", "get_declared_interfaces", "get_declared_traits"))
PHP_DATES = frozenset(("date", "gmdate", "strftime", "gmstrftime", "idate"))
PHP_STREAMS = frozenset(("fopen", "file_get_contents", "file", "readfile"))      # these can also read what stands in the program
PHP_DICE = frozenset(("rand", "mt_rand", "random_int", "array_rand", "shuffle", "str_shuffle"))          # known after mt_srand(3)
_A_DATE_RE = re.compile(r"[12]\d{3}|@\d")


def is_a_date(said: str) -> bool:
    """ "2020-01-01", and not "tomorrow": the same on every day"""
    return _A_DATE_RE.search(said) is not None


def php_in_memory(said: str) -> bool:
    """fopen("php://memory", "w+"): a file with nothing in it yet"""
    return said.lower().startswith(("php://memory", "php://temp"))


# -- Ruby -----------------------------------------------------------------------------------------------------------------------
RUBY_NAMES = frozenset("""
    Base64 String Array Integer Float Numeric Hash Math Zlib JSON Struct Data Set SortedSet Range Symbol Regexp MatchData Kernel Object BasicObject Module Class CGI URI File
    Shellwords CSV StringIO format sprintf lambda proc method send __send__ public_send binding itself loop Inflate Comparable Enumerable Marshal IO OpenStruct raise freeze
    puts print p block_given? Rational Complex BigDecimal Proc Method UnboundMethod NilClass TrueClass FalseClass Encoding UTF_8 Queue SizedQueue Thread Fiber Ractor Mutex
    Monitor ConditionVariable ObjectSpace WeakRef Date DateTime Time Matrix Vector YAML Psych StringScanner Pathname REXML SimpleDelegator Delegator DelegateClass ERB
    Enumerator Digest Abbrev OptionParser OptParse PP Prime Ripper TSort Exception StandardError RuntimeError ArgumentError NameError NoMethodError KeyError IndexError Observable Singleton Forwardable SingleForwardable MonitorMixin WeakMap WeakKeyMap
    TypeError RangeError StopIteration FrozenError Signal catch throw Random GzipReader GzipWriter Deflate""".split())
RUBY_TELLS_OF = frozenset("""
    local_variables global_variables instance_variables class_variables constants methods instance_methods public_instance_methods private_instance_methods singleton_methods
    public_methods private_methods members caller caller_locations subclasses descendants""".split())          # what these say stands in the file
RUBY_OF_ALL = frozenset(("caller", "caller_locations", "global_variables", "subclasses", "descendants"))                  # and these speak of other files too
RUBY_HAS_CONSTANTS = frozenset("""
    BigDecimal Date DateTime Digest Encoding Errno ERB Etc File FileTest IO GC Process Signal Socket OpenSSL SSL Addrinfo RbConfig Random Ractor Readline Reline Rinda StringScanner
    IPAddr Kernel Logger Severity Gem Bundler ObjectSpace Open3 PStore PTY RubyVM Shellwords Syslog TSort Tempfile Timeout Trace TracePoint URI WEBrick Zlib Fcntl Fiddle Find
    FileUtils Ripper CGI CSV JSON Psych YAML Matrix Prime PP Set Constants""".split())                 # File::SEPARATOR
_RUBY_CONSTANT_RE = re.compile(r"(?!(?:HTTPS?|FTP|SMTP|IMAP|POP3?|SSL|X509|ASN1|BN|RSA|DSA|DH|EC|HMAC|MD5|SHA\d+|RMD160|PKCS\d+|IO|URI|ERB|CGI|CSV|JSON|YAML|DRB)\Z)[A-Z][A-Z0-9_]+(?:NaN)?|Separator|E|NaN|(?:Minus)?Infinity|Revision|Version|AF_DECnet")


def is_a_ruby_constant(module: str, name: str) -> bool:
    """File::SEPARATOR, RUBY_VERSION; and Net::HTTP is a class"""
    return name[:5] == "RUBY_" if not module else (module in RUBY_HAS_CONSTANTS or module in RUBY_NAMES) and _RUBY_CONSTANT_RE.fullmatch(name) is not None


RUBY_OF_NOW = frozenset(("Time", "DateTime"))                       # Time.new, given nothing
_RUBY_ASKS = frozenset("""
    gets read readline readlines rand getc params env now popen object_id hash readlink getenv today load_file safe_load_file unsafe_load_file foreach open
    children entries glob each_child realpath expand_path pwd getwd home stat lstat binread sysread readpartial read_nonblock recv accept each_object
    random_bytes urandom gethostname getlogin seed new_seed birthtime atime mtime ctime""".split())
RUBY_BARE = frozenset(("parse!", "parse", "order!", "order", "permute!", "permute", "getopts"))


_RUBY_READS = frozenset(("read", "gets", "getc", "getch", "readline", "readlines", "readpartial", "sysread", "each_line", "readchar", "readbyte", "getbyte", "string"))


def ruby_asks(name: str, bare: bool, path: str = "") -> bool:
    """A method that asks the world. bare: it is given nothing (OptionParser#parse! reads what the program was given then).
    path: how what it is asked of was made, "StringIO.new", when that is known"""
    first, _, more = path.partition(".")
    if first == "Random" and more[:3] == "new":                     # Random.new(3).rand(26): the same every time
        return False
    if name in _RUBY_READS and first and first not in ("URI", "Pathname", "IO", "File", "Dir", "Net", "Open3", "Socket", "TCPSocket", "Kernel"):
        return False                                                # StringIO.new("a").read
    return name in _RUBY_ASKS or bare and name in RUBY_BARE
