"""Cut what the local model listed down to the private part of it.

A small model often lists the words around a private value too: `DB_USER=kiosk_reader`,
"Contact: Dana Whitfield", or a whole instruction ("Owner: followed by the name and email of the
contact"). Masked as one, Claude can't tell the label from the value, or never sees what it was asked
to do, and the sentence ends up in the user's file.

One rule keeps this safe: a word is only left unmasked when it is on a fixed list of ordinary words.
When anything else would be left out, or what remains is too short or too common to mask by itself,
the whole item is masked exactly as the model listed it.
"""
from __future__ import annotations

import re
from pathlib import Path

# Words that describe a detail or ask for one, without being one. A text made only of these says
# nothing about anybody, whatever type the model gave it. Never add a word that carries news by itself.
FIELD = frozenset("""
    owner contact contacts name names email emails phone telephone mobile address addresses number date title
    id client customer company person user username account notes note readme details detail info recipient sender
    assignee manager surname firstname lastname fullname password host database server
""".split())
_FUNCTION = frozenset("""
    a an the this that these those it its they them their he she his her you your we our us i me my who whom whose
    which what where when how there here and or but nor not no if so as of in on at to for from by with into
    about above below under after before between is are was were be been being am do does did done has have had
    can could should would must shall add added write written put say says said use using follow followed
    follows then also just only each every all any both one same other new existing first last full
    please make sure keep give given include including below exactly word words text value values
    line file field invoice order ticket project team billing
    md txt csv json yml yaml toml env db app api url uri port dir path config key var localhost
    dont doesnt isnt arent thats
""".split())
# "Contact Name", "Email Address": a column heading, not somebody's name
_HEADING = frozenset({"name", "email", "phone", "address", "number", "id", "date"})
_ORG_JOINERS = frozenset({"of", "the", "and", "for", "in", "at", "on", "to"})
# ordinary after "who", "it" and the like ("the person who will sign"), names anywhere else ("ask will")
_ALSO_NAMES = frozenset({"will", "may", "mark", "grant", "bill", "grace", "hope", "chase", "rose", "joy", "faith",
                         "dawn", "art", "june", "april", "august"})
# may be cut off the front of a name ("Contact Dana Whitfield"). Not "An", "My", "Do" or "Key": in "An Nguyen"
# that is half of the name
_LEAD_IN = (FIELD - {"date", "host"}) | frozenset({"the", "this", "that", "for", "to", "from", "with", "and", "add",
                                                   "put", "write", "use", "please", "give", "include", "keep"})
_SURNAMES = frozenset({"field", "key", "line", "word", "host"})  # with a capital and by itself: maybe somebody's
# a capitalised word before one of these is who the sentence is about: "Do is the owner", "On and Dana"
_AFTER_NAME = frozenset({"is", "was", "are", "were", "has", "had", "does", "did", "and", "or", "can", "could",
                         "should", "would", "must"})
_NO_VALUE = frozenset({"localhost", "true", "false", "null", "none"})  # DB_HOST=localhost
_DAYS = frozenset("""monday tuesday wednesday thursday friday saturday sunday january february july september october
    november december""".split())
# a capitalised ordinary word before one of these is a verb ("Update the file for Dana"), not a name
_AFTER_VERB = frozenset({"the", "a", "an", "this", "that", "these", "your", "our", "my", "his", "her", "their"})
_BEFORE_DAY = frozenset({"on", "by", "until", "before", "after", "this", "next", "last", "every", "since", "from", "in"})
# what follows is a secret even when it is an ordinary word ("password: invoice")
_SAYS_SECRET = re.compile(r"(?i)(?:password|passwd|passphrase|passcode|pwd|secret|token)\w*[\"'`*]*\s*(?:[:=]|(?:is|was)\b)")
_BEFORE_WILL = frozenset({"who", "which", "that", "it", "this", "there", "they", "we", "you", "i"})


def _words(name: str) -> frozenset[str]:
    lines = (Path(__file__).parent / "data" / name).read_text(encoding="utf-8").splitlines()
    return frozenset(w for line in lines if not line.startswith("#") for w in line.split())


_GIVEN = frozenset(w.lower() for w in _words("given_names.txt"))
_TIGHT = (FIELD | _FUNCTION) - _GIVEN
_COMMON = _words("common_words.txt") - _GIVEN - _ALSO_NAMES

_TOKEN = re.compile(r"[^\W_]+(?:['’][^\W_]+)*")
_CAMEL = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+|[^\W\d_]+")
_LABEL = re.compile(r"[\W_]*(?P<label>[^\W\d][\w.\-]*(?: [\w.\-]+){0,3})[\"'`*]*[ \t]*(?P<op>:(?!//)|=)[ \t]*")
_BREAK = re.compile(r"[.,:;!?()\[\]{}<>\"|]")


def _tight(word: str) -> bool:
    return re.sub("['’]", "", word.lower()) in _TIGHT


def _common(word: str) -> bool:
    """A lower-case ordinary word, also with an ending: signs, signed, signing."""
    w = re.sub("['’]", "", word)
    if not w.isascii() or not w.islower() or w in _GIVEN or w in _ALSO_NAMES:
        return False
    if w in _TIGHT or w in _COMMON:
        return True
    for end in ("s", "es", "d", "ed", "ing", "ly"):
        stem = w[:-len(end)]
        if w.endswith(end) and len(stem) >= 3 and (stem in _COMMON or stem in _TIGHT or (
                end in ("ed", "ing") and (stem + "e" in _COMMON or stem[-1] == stem[-2] and stem[:-1] in _COMMON))):
            return True
    return False


def _is_label(label: str) -> bool:
    """"Owner", "DB_USER", "invoice number". Not "Dana", nor "Acme contact"."""
    words = [p for t in _TOKEN.findall(label) for p in _CAMEL.findall(t)]
    if len(words) == 1 and words[0].istitle() and words[0].lower() in _SURNAMES:
        return False
    return all(_tight(w) or _common(w) and _tight(words[-1]) for w in words)


class _Chunk:
    """Characters without a space between them, less the punctuation around them."""

    def __init__(self, start: int, end: int, text: str, handle: bool = False):
        self.start, self.end, self.text = start, end, text
        self.handle = handle  # @target is somebody's account
        self.words = _TOKEN.findall(text)
        self.capital = any(c.isupper() for c in text)


def _ordinary(chunks: list[_Chunk], breaks: list[bool], typ: str) -> list[bool]:
    """Which chunks may be shown. breaks[i]: punctuation stands between chunk i-1 and i."""
    out = [False] * len(chunks)
    i = 0
    while i < len(chunks):
        c = chunks[i]
        if c.handle:
            i += 1
            continue
        if len(c.words) > 1:  # README.md and follow-up, but kiosk_reader is somebody's login
            out[i] = all(_tight(w) or "_" not in c.text and _common(w) for w in c.words)
            i += 1
            continue
        if not c.capital:
            before = chunks[i - 1] if i else None
            w = c.text.lower()
            if w in _ALSO_NAMES:
                out[i] = before is not None and out[i - 1] and before.text.lower() in _BEFORE_WILL
            else:  # the word after a given name is a surname ("dana short"), unless it's "is" or "and"
                out[i] = _tight(w) or _common(c.text) and not (before and not breaks[i] and before.text.lower() in _GIVEN)
            i += 1
            continue
        j = i + 1  # capitalised words in a row: "Contact Dana Whitfield"
        while j < len(chunks) and chunks[j].capital and len(chunks[j].words) == 1 and not breaks[j]:
            j += 1
        run = chunks[i:j]
        if all(_tight(x.text) for x in run):
            w = c.text.lower()
            # "Add the owner"; not a lone "Line"
            first = (i == 0 or breaks[i]) and j < len(chunks) and not breaks[j] and chunks[j].text not in _AFTER_NAME
            shown = w not in _SURNAMES and (w in FIELD or first) if len(run) == 1 else run[-1].text.lower() in _HEADING
            out[i:j] = [shown] * len(run)
        elif len(run) == 1 and c.text.lower() in _DAYS:  # "on Monday"
            out[i] = i > 0 and not breaks[i] and out[i - 1] and chunks[i - 1].text.lower() in _BEFORE_DAY
        elif len(run) == 1 and (i == 0 or breaks[i]) and j < len(chunks) and not breaks[j] \
                and chunks[j].text in _AFTER_VERB:
            out[i] = _common(c.text.lower())
        elif typ == "PERSON":
            k = i
            while chunks[k].text.lower() in _LEAD_IN:
                out[k] = True
                k += 1
        i = j
    return out


def _body(item: str, a: int, b: int, typ: str, op: str, strict: bool) -> list[tuple[int, int]]:
    """The private parts of item[a:b], which has no label in front any more. op: ":" or "=" if it had one."""
    chunks = []
    for m in re.finditer(r"\S+", item[a:b]):
        toks = list(_TOKEN.finditer(m.group(0)))
        if toks:
            s = a + m.start()
            chunks.append(_Chunk(s + toks[0].start(), s + toks[-1].end(), item[s + toks[0].start():s + toks[-1].end()],
                                 "@" in m.group(0)[:toks[0].start()]))
    if not chunks:
        return []
    whole = [(chunks[0].start, chunks[-1].end)]
    breaks = [i > 0 and bool(_BREAK.search(item[chunks[i - 1].end:chunks[i].start])) for i in range(len(chunks))]
    if strict or typ not in ("PERSON", "ORG"):
        # "anything else confidential" can be a plain sentence, so only a text that names a detail
        # without giving one is let go. It may use other ordinary words if it asks for two details:
        # "Owner: followed by the name and email of the kiosk contact"
        if op and len(chunks) == 1 and chunks[0].text.lower() in _NO_VALUE:
            return []
        if op == "=" or op and len(chunks) == 1 and chunks[0].text.lower() not in FIELD:
            return whole  # DB_USER=app_user, "Username: new_client": a value, whatever it is made of
        asks = (op or typ in ("PERSON", "ORG")) and sum(c.text in _HEADING for c in chunks) >= 2
        shown = _ordinary(chunks, breaks, typ)
        return [] if all(o and (asks or all(map(_tight, c.words))) for o, c in zip(shown, chunks)) else whole
    if not op and not any(_tight(w) for c in chunks for w in c.words):
        return whole  # a name, not a sentence
    shown = _ordinary(chunks, breaks, typ)
    if typ == "ORG":  # Bank of America, Department of the Interior
        i = 0
        while i < len(chunks):
            j = i
            while j < len(chunks) and shown[j] and chunks[j].text in _ORG_JOINERS:
                j += 1
            if 0 < i < j < len(chunks) and j - i <= 2 and chunks[i - 1].capital and chunks[j].capital \
                    and not shown[i - 1] and not shown[j]:
                shown[i:j] = [False] * (j - i)
            i = max(j, i + 1)
    parts: list[tuple[int, int]] = []
    for i, c in enumerate(chunks):
        if shown[i]:
            continue
        if i and not shown[i - 1]:
            parts[-1] = (parts[-1][0], c.end)
        else:
            parts.append((c.start, c.end))
    # an unknown word in lower case is only cut out of a sentence when nothing says it's a name
    if len(chunks) > 1 and any(item[s:e].islower() and item[s:e].isalpha() and item[s:e] not in _GIVEN
                               for s, e in parts):
        return whole
    return parts


def _usable(piece: str, public: frozenset[str]) -> bool:
    """Can this be masked by itself? It is then also masked wherever else it occurs, in every session,
    and seeing it under another identity counts as a crossing. So not "Button", "Target" or "GitHub"."""
    if len(piece) < 3 or not any(c.isalnum() for c in piece):
        return False
    if piece.isdigit():
        return len(piece) >= 6  # a port or a count stands in a hundred other places
    words = piece.split()
    if len(words) == 1 and piece.isalpha() and piece.lower() in _ALSO_NAMES:
        return not piece.islower()
    return not all(w.isalpha() and (_tight(w) or _common(w.lower()) or w.lower() in _DAYS or w.lower() in public)
                   for w in words)


def ordinary(piece: str) -> bool:
    """Is this made of ordinary words only ("version"), so that seeing it elsewhere says nothing?"""
    return not _usable(piece, frozenset())


def _parts(item: str, typ: str, contact: tuple[re.Pattern, ...], public: frozenset[str],
           strict: bool) -> list[tuple[int, int]] | None:
    """The private parts of every line, or None when one can't be masked by itself, not even as a whole line."""
    out: list[tuple[int, int]] = []
    for line in re.finditer(r"[^\r\n]+", item):
        a, b = line.span()
        parts: list[tuple[int, int]] = []
        op, kind, secret, name = "", typ, None, None
        while m := _LABEL.match(item, a, b):
            if _is_label(m["label"]):
                pass
            elif m["op"] == "=" and " " not in m["label"]:
                parts.append(m.span("label"))  # ACME_USER=reader: the name can be private too
            else:
                name = m.end()  # "Codename: project light": the label isn't known, but a value follows it
                break
            secret = secret or _SAYS_SECRET.search(item, a, m.end())
            a, op = m.end(), m["op"]
            if op == "=":  # a setting's value is a value, also when it is made of ordinary words
                kind = "OTHER"
        secret = secret or _SAYS_SECRET.search(item, a, b)
        if secret:  # the rest of the line, in one piece
            v = re.search(r"[^\s\"'`,](?:.*[^\s\"'`,])?", item[max(a, secret.end()):b])
            if v:
                at = max(a, secret.end())
                parts.append((at + v.start(), at + v.end()))
                b = at
        held = sorted(m.span() for p in contact for m in p.finditer(item, a, b))
        for s, e in held:
            if s < a:
                continue
            parts += _body(item, a, s, kind, op, strict) + [(s, e)]
            a = e
        parts += _body(item, a, b, kind, op, strict)
        if name is not None and not any(e > name for _, e in parts):
            parts += _body(item, name, b, kind, ":", True)
        if not all(_usable(item[s:e], public) for s, e in parts):
            text = line.group(0).strip()  # DB_USER=admin in a list of settings: the other lines stay readable
            if not _usable(text, public):
                return None
            at = item.index(text, line.start())
            parts = [(at, at + len(text))]
        out += parts
    return out


def narrow(item: str, typ: str, contact: tuple[re.Pattern, ...] = (),
           public: frozenset[str] = frozenset()) -> list[tuple[int, int]]:
    """(start, end) of what to mask in `item`: [(0, len(item))] for all of it, [] for nothing.

    `contact`: patterns of emails and phone numbers, which get a placeholder of their own.
    `public`: words that are never private by themselves, in lower case."""
    whole = [(0, len(item))]
    if "[[" in item:
        return whole
    # The model says somebody is named here. If all of it is ordinary words, the name may be one of them
    # ("Client: target") or the type may be wrong ("We are closing the office"): the strict rule decides.
    parts = _parts(item, typ, contact, public, False)
    if parts == []:
        parts = _parts(item, typ, contact, public, True)
    if parts is None:
        return whole
    if len(parts) == 1 and not _TOKEN.search(item[:parts[0][0]] + " " + item[parts[0][1]:]):
        return whole  # only punctuation around it
    return parts
