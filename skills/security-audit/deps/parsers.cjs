"use strict";

/**
 * Dependencies that parse data from a source that can be untrusted: one list for each kind and ecosystem. The
 * dependency-parser step (cross-unit.cjs --dep-parsers) and advise.cjs read it. The names are as the lockfiles name
 * them (deps/scan-deps.cjs). A Go entry is a module path: it also matches each module below it (`.../v2`).
 */

const PARSERS = Object.freeze([
  ["mail and MIME", {
    npm: ["mailparser", "postal-mime", "mailsplit", "libmime", "emailjs-mime-parser", "mimetext", "eml-parser"],
    go: ["github.com/emersion/go-message", "github.com/jhillyerd/enmime", "github.com/emersion/go-imap", "github.com/emersion/go-smtp"],
    pypi: ["flanker", "mail-parser", "eml-parser"], cargo: ["mailparse", "mail-parser"], rubygems: ["mail"],
    maven: ["com.sun.mail:jakarta.mail", "org.eclipse.angus:angus-mail", "com.sun.mail:javax.mail"],
    packagist: ["php-mime-mail-parser/php-mime-mail-parser", "zbateson/mail-mime-parser", "symfony/mime"], nuget: ["MimeKit"], hex: ["mail"], pub: ["mime"],
  }],
  ["XML", {
    npm: ["xml2js", "fast-xml-parser", "@xmldom/xmldom", "xmldom", "sax", "libxmljs", "libxmljs2", "xml-crypto", "txml", "xpath", "xml-js"],
    go: ["github.com/beevik/etree", "github.com/antchfx/xmlquery", "github.com/russellhaering/goxmldsig", "github.com/crewjam/saml"],
    pypi: ["lxml", "xmltodict", "defusedxml", "python3-saml", "xmlsec"], cargo: ["quick-xml", "xml-rs", "roxmltree", "xmltree"], rubygems: ["nokogiri", "rexml", "ox", "ruby-saml"],
    maven: ["org.dom4j:dom4j", "xerces:xercesImpl", "com.fasterxml.jackson.dataformat:jackson-dataformat-xml", "org.opensaml:opensaml-core"],
    packagist: ["onelogin/php-saml", "sabre/xml"], nuget: ["System.Security.Cryptography.Xml"], hex: ["sweet_xml", "saxy", "samly"], pub: ["xml"],
  }],
  ["HTML and Markdown", {
    npm: ["htmlparser2", "parse5", "cheerio", "jsdom", "linkedom", "node-html-parser", "sanitize-html", "dompurify", "isomorphic-dompurify", "marked", "markdown-it", "turndown", "remark-parse", "micromark"],
    go: ["golang.org/x/net", "github.com/PuerkitoBio/goquery", "github.com/microcosm-cc/bluemonday", "github.com/yuin/goldmark", "github.com/gomarkdown/markdown"],
    pypi: ["beautifulsoup4", "html5lib", "bleach", "markdown", "mistune", "nh3"], cargo: ["html5ever", "scraper", "ammonia", "pulldown-cmark", "comrak"],
    rubygems: ["loofah", "sanitize", "kramdown", "redcarpet", "commonmarker"], maven: ["org.jsoup:jsoup", "org.owasp.antisamy:antisamy", "org.commonmark:commonmark"],
    packagist: ["ezyang/htmlpurifier", "league/commonmark", "erusev/parsedown", "masterminds/html5"], nuget: ["HtmlAgilityPack", "AngleSharp", "HtmlSanitizer", "Markdig"],
    hex: ["floki", "earmark", "html_sanitize_ex"], pub: ["html", "markdown"],
  }],
  ["YAML", {
    npm: ["js-yaml", "yaml"], go: ["gopkg.in/yaml.v2", "gopkg.in/yaml.v3", "sigs.k8s.io/yaml", "github.com/goccy/go-yaml", "go.yaml.in/yaml"],
    pypi: ["pyyaml", "ruamel.yaml"], cargo: ["serde_yaml", "yaml-rust", "yaml-rust2"], rubygems: ["psych"],
    maven: ["org.yaml:snakeyaml", "com.fasterxml.jackson.dataformat:jackson-dataformat-yaml"], packagist: ["symfony/yaml"], nuget: ["YamlDotNet"], hex: ["yaml_elixir", "yamerl"], pub: ["yaml"],
  }],
  ["JSON5, TOML, and other config formats", {
    npm: ["json5", "@iarna/toml", "toml", "smol-toml", "hjson", "jsonc-parser", "ini"],
    go: ["github.com/BurntSushi/toml", "github.com/pelletier/go-toml", "github.com/tidwall/gjson", "github.com/buger/jsonparser", "github.com/valyala/fastjson"],
    pypi: ["toml", "tomli", "json5"], cargo: ["toml", "json5"], rubygems: ["toml-rb"], maven: ["com.fasterxml.jackson.core:jackson-databind", "com.google.code.gson:gson"],
    nuget: ["Newtonsoft.Json"], hex: ["toml"],
  }],
  ["image", {
    npm: ["sharp", "jimp", "image-size", "exifr", "pngjs", "jpeg-js", "exif-parser", "probe-image-size"],
    go: ["golang.org/x/image", "github.com/disintegration/imaging", "github.com/rwcarlsen/goexif"], pypi: ["pillow", "imageio", "wand"], cargo: ["image", "png", "jpeg-decoder", "kamadak-exif"],
    rubygems: ["mini_magick", "rmagick", "image_processing"], maven: ["com.twelvemonkeys.imageio:imageio-core", "com.drewnoakes:metadata-extractor"],
    packagist: ["intervention/image"], nuget: ["SixLabors.ImageSharp", "Magick.NET-Q16-AnyCPU"], pub: ["image"],
  }],
  ["archive and compression", {
    npm: ["tar", "tar-stream", "tar-fs", "adm-zip", "yauzl", "unzipper", "jszip", "decompress", "node-stream-zip", "extract-zip", "fflate", "pako"],
    go: ["github.com/mholt/archiver", "github.com/klauspost/compress", "github.com/ulikunitz/xz", "github.com/nwaples/rardecode", "github.com/mholt/archives"],
    pypi: ["py7zr", "rarfile", "zipfile36"], cargo: ["zip", "tar", "flate2", "zstd", "xz2"], rubygems: ["rubyzip", "minitar"],
    maven: ["org.apache.commons:commons-compress", "net.lingala.zip4j:zip4j"], nuget: ["SharpZipLib", "SharpCompress"], pub: ["archive"],
  }],
  ["PDF and documents", {
    npm: ["pdfjs-dist", "pdf-parse", "pdf-lib", "mammoth", "xlsx", "exceljs"], go: ["github.com/ledongthuc/pdf", "github.com/pdfcpu/pdfcpu", "github.com/xuri/excelize"],
    pypi: ["pypdf", "pypdf2", "pdfminer.six", "pymupdf", "openpyxl", "python-docx"], cargo: ["lopdf", "pdf", "calamine"], rubygems: ["pdf-reader", "roo"],
    maven: ["org.apache.pdfbox:pdfbox", "org.apache.tika:tika-core", "org.apache.poi:poi"], packagist: ["smalot/pdfparser", "phpoffice/phpspreadsheet"], nuget: ["PdfPig", "itext7"],
  }],
  ["regular expression engines", {
    npm: ["re2", "xregexp"], go: ["github.com/dlclark/regexp2", "github.com/wasilibs/go-re2"], pypi: ["regex", "google-re2"], cargo: ["regex", "fancy-regex", "onig"], rubygems: ["re2"],
  }],
  ["URL, path, and request parsers", {
    npm: ["url-parse", "whatwg-url", "qs", "query-string", "path-to-regexp", "ipaddr.js", "ip", "tough-cookie", "cookie", "content-disposition", "content-type", "busboy", "formidable", "multer", "uri-js", "tldts", "psl", "ua-parser-js", "find-my-way", "router"],
    go: ["github.com/caddyserver/caddy", "github.com/gorilla/mux", "github.com/go-chi/chi", "github.com/julienschmidt/httprouter", "github.com/gorilla/schema", "github.com/labstack/echo", "github.com/gin-gonic/gin", "github.com/gofiber/fiber", "github.com/valyala/fasthttp"],
    pypi: ["urllib3", "yarl", "furl", "python-multipart", "multipart", "werkzeug", "starlette"], cargo: ["url", "httparse", "http", "hyper", "matchit", "multer", "cookie"],
    rubygems: ["addressable", "rack", "multipart-post"], packagist: ["guzzlehttp/psr7", "symfony/http-foundation", "league/uri"], hex: ["plug"],
  }],
  ["protocol and token decoders", {
    npm: ["ws", "protobufjs", "msgpackr", "@msgpack/msgpack", "cbor", "cbor-x", "bson", "avsc", "graphql", "jsonwebtoken", "jose", "jwt-decode", "csv-parse", "papaparse", "fast-csv", "asn1.js", "node-forge"],
    go: ["github.com/gorilla/websocket", "nhooyr.io/websocket", "github.com/coder/websocket", "google.golang.org/protobuf", "github.com/golang/protobuf", "github.com/vmihailenco/msgpack", "github.com/fxamacker/cbor", "go.mongodb.org/mongo-driver", "github.com/go-jose/go-jose", "github.com/golang-jwt/jwt", "github.com/lestrrat-go/jwx", "github.com/graph-gophers/graphql-go", "github.com/99designs/gqlgen", "github.com/miekg/dns"],
    pypi: ["msgpack", "protobuf", "cbor2", "pyjwt", "python-jose", "graphql-core", "asn1crypto", "dnspython"], cargo: ["prost", "rmp-serde", "ciborium", "serde_cbor", "tungstenite", "jsonwebtoken", "async-graphql", "der", "asn1-rs"],
    rubygems: ["msgpack", "google-protobuf", "jwt", "graphql"], maven: ["com.google.protobuf:protobuf-java", "com.nimbusds:nimbus-jose-jwt", "io.jsonwebtoken:jjwt-api", "org.bouncycastle:bcprov-jdk18on"],
    packagist: ["firebase/php-jwt", "lcobucci/jwt", "webonyx/graphql-php"], nuget: ["System.IdentityModel.Tokens.Jwt", "Google.Protobuf", "MessagePack", "GraphQL"],
    hex: ["joken", "msgpax", "protobuf", "absinthe"], pub: ["protobuf", "dart_jsonwebtoken", "csv"],
  }],
]);

// The name that the code imports, where it is not the name of the package. The keys are in the form of plainName.
const IMPORT_NAMES = Object.freeze({
  pypi: { pyyaml: "yaml", "ruamel-yaml": "ruamel.yaml", beautifulsoup4: "bs4", pillow: "PIL", pymupdf: "fitz", "python-multipart": "multipart", pyjwt: "jwt", "python-jose": "jose",
    "pdfminer-six": "pdfminer", "google-re2": "re2", "python-docx": "docx", protobuf: "google.protobuf", dnspython: "dns", "graphql-core": "graphql", pypdf2: "PyPDF2",
    "mail-parser": "mailparser", "eml-parser": "eml_parser", "python3-saml": "onelogin" },
});

/** A package name for a comparison: lower case, and for PyPI -, _, and . as one separator. uv.lock has pdfminer-six for pdfminer.six. */
const plainName = (ecosystem, name) => (ecosystem === "pypi" ? name.toLowerCase().replace(/[-_.]+/g, "-") : name.toLowerCase());

// One map for each ecosystem: plainName -> kind.
const BY_ECOSYSTEM = new Map();
for (const [kind, lists] of PARSERS) for (const [ecosystem, names] of Object.entries(lists)) {
  if (!BY_ECOSYSTEM.has(ecosystem)) BY_ECOSYSTEM.set(ecosystem, new Map());
  for (const name of names) BY_ECOSYSTEM.get(ecosystem).set(plainName(ecosystem, name), kind);
}

/** The kind of parser that a locked package is, or null. A Go module matches an entry and each module below it. */
function parserKind(ecosystem, name) {
  const map = BY_ECOSYSTEM.get(ecosystem);
  if (!map || typeof name !== "string") return null;
  const key = plainName(ecosystem, name);
  if (map.has(key)) return map.get(key);
  if (ecosystem === "go") for (const [entry, kind] of map) if (key.startsWith(`${entry}/`)) return kind;
  return null;
}

/** The module name that source code imports for a package: the name of IMPORT_NAMES, else the package name with `_` for `-`. */
function importName(ecosystem, name) {
  const map = IMPORT_NAMES[ecosystem] || {};
  return map[plainName(ecosystem, String(name))] || String(name).replace(/-/g, "_");
}

module.exports = { IMPORT_NAMES, PARSERS, importName, parserKind, plainName };
