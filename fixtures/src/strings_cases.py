"""عيّنة سترنجات شاملة: عربي وإنجليزي ولغات وترميزات وحالات حدّية.

Comprehensive string fixture: Arabic, English and other languages,
UTF-8/UTF-16 encodings, escapes, docstrings, message catalogs, bytes,
f-strings, long/empty/symbol strings, classes and functions.  The
program is deterministic: main() prints counts, lengths and hashes.
"""

import hashlib
import json
import re
import unicodedata
from collections import OrderedDict

# ---------------------------------------------------------------- Arabic
GREETING_AR = "مرحباً بالعالم"
GREETING_SAUDI = "هلا والله، حياك الله يا بطل"
GREETING_SAUDI_2 = "وشلونك؟ عساك طيّب، الأمور تمام إن شاء الله"
ARABIC_DIACRITICS = "السَّلَامُ عَلَيْكُمْ وَرَحْمَةُ اللهِ وَبَرَكَاتُهُ"
ARABIC_TATWEEL = "الســـلام عليـــكم"
ARABIC_DIGITS = "الأرقام العربية: ٠١٢٣٤٥٦٧٨٩"
ARABIC_PUNCT = "هل هذا صحيح؟ نعم، بالتأكيد؛ شكراً لك."
ARABIC_MIXED_RTL = "المستخدم Ahmed سجّل الدخول بنجاح"
ARABIC_TECH = "فشل الاتصال بالخادم، حاول مرة أخرى لاحقاً"
ARABIC_LONG_SENTENCE = (
    "هذا نص عربي طويل يستخدم لاختبار استرجاع النصوص العربية من الملفات "
    "المترجمة، ويحتوي على كلمات متعددة وعلامات ترقيم مختلفة، مثل الفاصلة "
    "والنقطة وعلامة الاستفهام؟ وينتهي بعبارة: بالتوفيق والنجاح الدائم."
)

# ---------------------------------------------------------------- English
GREETING_EN = "Hello, world!"
ENGLISH_SENTENCE = "The quick brown fox jumps over the lazy dog."
ENGLISH_TECH = "Connection to the server failed; please retry later."
ENGLISH_QUOTES = 'She said "hello" and he replied \'hi there\'.'

# ------------------------------------------------------- other languages
FRENCH = "Bonjour le monde, comment allez-vous aujourd'hui ?"
SPANISH = "¡Hola mundo! ¿Cómo estás? Muy bien, gracias."
GERMAN = "Guten Tag, wie geht es Ihnen? Grüße aus München."
RUSSIAN = "Привет, мир! Как дела?"
CHINESE = "你好，世界！这是一个测试。"
JAPANESE = "こんにちは、世界！これはテストです。"
KOREAN = "안녕하세요, 세계! 이것은 테스트입니다."
HINDI = "नमस्ते दुनिया, आप कैसे हैं?"
HEBREW = "שלום עולם, מה שלומך?"
GREEK = "Γειά σου κόσμε, τι κάνεις;"
TURKISH = "Merhaba dünya, nasılsınız? Teşekkür ederim."
EMOJI = "🚀🔥✨🎉"
EMOJI_ZWJ = "👨‍👩‍👧‍👦"
FLAG_SA = "🇸🇦"
MATH_SYMBOLS = "∑∫√π∞≠≤≥±×÷αβγΩ"

# ---------------------------------------------------------------- escapes
ESCAPED_NEWLINE = "line one\nline two\nline three"
ESCAPED_TAB = "column1\tcolumn2\tcolumn3"
ESCAPED_BACKSLASH = "C:\\Users\\ahmed\\Documents\\file.txt"
ESCAPED_QUOTES = "double \"quote\" and single 'quote'"
ESCAPED_HEX = "\x48\x65\x6c\x6c\x6f"
ESCAPED_UNICODE = "\u0633\u0644\u0627\u0645"
ESCAPED_UNICODE_LONG = "\U0001f600"
ESCAPED_OCTAL = "\110\145\154\154\157"
RAW_STRING = r"\d+\s\w+\\[a-z]+$"
REGEX_PATTERN = r"^(?P<user>[a-zA-Z0-9_.+-]+)@(?P<host>[a-zA-Z0-9-]+)\.[a-zA-Z]+$"
MULTILINE = """first line
second line
third line"""
MULTILINE_AR = """السطر الأول
السطر الثاني
السطر الثالث"""

# ------------------------------------------------------------- edge cases
EMPTY = ""
SINGLE_CHAR = "x"
SINGLE_ARABIC = "ع"
SPACES = "   "
SYMBOLS = "!@#$%^&*()_+-=[]{}|;':\",./<>?`~"
URL = "https://example.com/path?query=قيمة&lang=ar#fragment"
JSON_TEXT = '{"name": "أحمد", "age": 30, "tags": ["a", "b"]}'
SQL_TEXT = "SELECT * FROM users WHERE name = 'أحمد' AND age > 18;"
FORMAT_TEMPLATE = "Hello {name}, you have {count} new messages."
PERCENT_TEMPLATE = "Hello %s, you have %d new messages."
DOLLAR_TEMPLATE = "Hello $name, welcome to $place."
LONG_STRING = (
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
)

# ------------------------------------------------------------------ bytes
BYTES_EMPTY = b""
BYTES_ASCII = b"hello bytes"
BYTES_BINARY = b"\x00\x01\x02\x03\xff\xfe\xfd"
BYTES_UTF8_AR = "مرحباً".encode("utf-8")
BYTES_UTF16_AR = "مرحباً".encode("utf-16-le")
BYTES_UTF16_BOM = "Hello".encode("utf-16")
BYTES_LITERAL_UTF8 = b"\xd9\x85\xd8\xb1\xd8\xad\xd8\xa8\xd8\xa7"
BYTES_LITERAL_UTF16 = b"H\x00e\x00l\x00l\x00o\x00"

# ---------------------------------------------------------- message dicts
MESSAGES = {
    "ar": {
        "welcome": "أهلاً وسهلاً بك",
        "goodbye": "إلى اللقاء، مع السلامة",
        "error": "حدث خطأ غير متوقع",
        "success": "تمت العملية بنجاح",
        "loading": "جارٍ التحميل...",
        "empty": "لا توجد نتائج",
    },
    "en": {
        "welcome": "Welcome aboard",
        "goodbye": "Goodbye, see you soon",
        "error": "An unexpected error occurred",
        "success": "Operation completed successfully",
        "loading": "Loading...",
        "empty": "No results found",
    },
    "fr": {
        "welcome": "Bienvenue à bord",
        "goodbye": "Au revoir, à bientôt",
        "error": "Une erreur inattendue s'est produite",
        "success": "Opération réussie",
    },
    "es": {
        "welcome": "Bienvenido a bordo",
        "goodbye": "Adiós, hasta pronto",
        "error": "Ocurrió un error inesperado",
    },
}

ORDERED_LABELS = OrderedDict([
    ("first", "الأول"),
    ("second", "الثاني"),
    ("third", "الثالث"),
])

ALL_GREETINGS = [
    GREETING_AR, GREETING_SAUDI, GREETING_EN, FRENCH, SPANISH,
    GERMAN, RUSSIAN, CHINESE, JAPANESE, KOREAN,
]
TUPLE_STRINGS = ("alpha", "beta", "gamma", "دلتا")
SET_STRINGS = {"red", "green", "blue", "أحمر"}


class MessageCatalog:
    """كتالوج رسائل متعدد اللغات.

    A multilingual message catalog with lookup and formatting.
    """

    default_locale = "ar"
    supported = ("ar", "en", "fr", "es")

    def __init__(self, locale="ar", fallback="en"):
        """تهيئة الكتالوج بلغة افتراضية ولغة احتياطية."""
        self.locale = locale
        self.fallback = fallback
        self.messages = MESSAGES

    def get(self, key, locale=None):
        """جلب رسالة بمفتاحها مع الرجوع للغة الاحتياطية."""
        chosen = locale or self.locale
        table = self.messages.get(chosen, {})
        if key in table:
            return table[key]
        return self.messages.get(self.fallback, {}).get(key, key)

    def format_message(self, key, **kwargs):
        """تنسيق رسالة بقيم مسماة."""
        template = self.get(key)
        return template.format(**kwargs) if kwargs else template

    @classmethod
    def locales(cls):
        """قائمة اللغات المدعومة."""
        return list(cls.supported)

    @staticmethod
    def is_arabic(text):
        """هل يحتوي النص على حروف عربية؟"""
        return any("\u0600" <= char <= "\u06ff" for char in text)

    def describe(self):
        return f"MessageCatalog(locale={self.locale!r}, fallback={self.fallback!r})"


class Greeter:
    """مُرحِّب يبني تحيات منسقة بعدة لغات."""

    def __init__(self, name="ضيف", title=""):
        self.name = name
        self.title = title

    def greet_ar(self):
        return f"أهلاً بك يا {self.name}، نورتنا!"

    def greet_en(self):
        return f"Hello, {self.name}! Welcome aboard."

    def greet_formal(self):
        prefix = f"{self.title} " if self.title else ""
        return f"السيد {prefix}{self.name}، تحية طيبة وبعد"

    def greet_many(self, names, separator="، "):
        return separator.join(f"هلا {name}" for name in names)


def encode_all(text):
    """ترميز النص بعدة ترميزات وإرجاع أطوالها."""
    return {
        "utf-8": len(text.encode("utf-8")),
        "utf-16-le": len(text.encode("utf-16-le")),
        "utf-16-be": len(text.encode("utf-16-be")),
        "utf-32-le": len(text.encode("utf-32-le")),
    }


def decode_bytes(data, encoding="utf-8", errors="strict"):
    """فك ترميز بايتات إلى نص."""
    return data.decode(encoding, errors)


def normalize_arabic(text, strip_diacritics=True):
    """تطبيع نص عربي بإزالة التشكيل والتطويل."""
    result = unicodedata.normalize("NFC", text)
    result = result.replace("ـ", "")
    if strip_diacritics:
        result = "".join(
            char for char in result
            if unicodedata.category(char) != "Mn"
        )
    return result


def summarize_strings(strings, *, sort=False, limit=0):
    """تلخيص قائمة سترنجات: العدد ومجموع الأطوال."""
    items = sorted(strings) if sort else list(strings)
    if limit:
        items = items[:limit]
    return {
        "count": len(items),
        "total_chars": sum(len(item) for item in items),
        "longest": max((len(item) for item in items), default=0),
    }


def build_report(title, lines, footer="انتهى التقرير"):
    """بناء تقرير نصي متعدد الأسطر."""
    parts = [f"=== {title} ==="]
    parts.extend(f"- {line}" for line in lines)
    parts.append(footer)
    return "\n".join(parts)


async def fetch_greeting(locale="ar"):
    """تحية غير متزامنة (لاختبار الدوال async)."""
    catalog = MessageCatalog(locale)
    return catalog.get("welcome")


def main():
    catalog = MessageCatalog("ar")
    greeter = Greeter("أحمد", title="المهندس")
    print(GREETING_AR)
    print(GREETING_SAUDI)
    print(GREETING_EN)
    print(catalog.get("welcome"), "|", catalog.get("welcome", "en"),
          "|", catalog.get("welcome", "fr"))
    print(greeter.greet_ar())
    print(greeter.greet_en())
    print(greeter.greet_formal())
    print(greeter.greet_many(["سارة", "خالد", "نورة"]))
    print("locales:", ",".join(MessageCatalog.locales()))
    print("is_arabic:", MessageCatalog.is_arabic(GREETING_AR),
          MessageCatalog.is_arabic(GREETING_EN))
    print("normalized:", normalize_arabic(ARABIC_DIACRITICS))
    print("encodings:", json.dumps(encode_all(GREETING_AR), sort_keys=True))
    print("utf16 roundtrip:", decode_bytes(BYTES_UTF16_AR, "utf-16-le"))
    print("utf8 bytes roundtrip:", decode_bytes(BYTES_LITERAL_UTF8))
    print("long length:", len(LONG_STRING))
    print("empty/single/spaces:", len(EMPTY), len(SINGLE_CHAR), len(SPACES))
    summary = summarize_strings(ALL_GREETINGS, sort=True)
    print("summary:", json.dumps(summary, sort_keys=True))
    digest = hashlib.sha256(
        "\n".join(sorted(ALL_GREETINGS)).encode("utf-8")
    ).hexdigest()
    print("digest:", digest)
    print("regex match:", bool(re.match(REGEX_PATTERN, "ahmed@example.com")))
    print(build_report("تقرير السترنجات", [GREETING_AR, GREETING_EN, FRENCH]))
    print("emoji:", EMOJI, FLAG_SA, len(EMOJI_ZWJ))
    print("templates:", FORMAT_TEMPLATE.format(name="أحمد", count=3))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
