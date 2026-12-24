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
    return all(_tight(w) or _common(w) and _tight(words[-1]) for w in words)


class _Chunk:
    """Characters without a space between them, less the punctuation around them."""

    def __init__(self, start: int, end: int, text: str):
        self.start, self.end, self.text = start, end, text
        self.words = _TOKEN.findall(text)
        self.capital = any(c.isupper() for c in text)


def _ordinary(chunks: list[_Chunk], breaks: list[bool], typ: str) -> list[bool]:
    """Which chunks may be shown. breaks[i]: punctuation stands between chunk i-1 and i."""
    out = [False] * len(chunks)
    i = 0
    while i < len(chunks):
        c = chunks[i]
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
            first = (i == 0 or breaks[i]) and j < len(chunks)  # "Add the owner"; not a lone "Line"
            shown = run[0].text.lower() in FIELD or first if len(run) == 1 else run[-1].text.lower() in _HEADING
            out[i:j] = [shown] * len(run)
        elif typ == "PERSON":
            k = i
            while _tight(chunks[k].text):
                out[k] = True
                k += 1
        i = j
    return out


def _body(item: str, a: int, b: int, typ: str, labelled: bool) -> list[tuple[int, int]]:
    """The private parts of item[a:b], which has no label in front any more."""
    chunks = []
    for m in re.finditer(r"\S+", item[a:b]):
        toks = list(_TOKEN.finditer(m.group(0)))
        if toks:
            s = a + m.start()
            chunks.append(_Chunk(s + toks[0].start(), s + toks[-1].end(), item[s + toks[0].start():s + toks[-1].end()]))
    if not chunks:
        return []
    whole = [(chunks[0].start, chunks[-1].end)]
    breaks = [i > 0 and bool(_BREAK.search(item[chunks[i - 1].end:chunks[i].start])) for i in range(len(chunks))]
    if typ not in ("PERSON", "ORG"):
        # "anything else confidential" can be a plain sentence, so only a text that names a detail
        # without giving one is let go
        # without giving one is let go. After a label it may use other ordinary words if it asks for
        # two details: "Owner: followed by the name and email of the kiosk contact"
        asks = labelled and sum(c.text in _HEADING for c in chunks) >= 2
        shown = _ordinary(chunks, breaks, typ)
        return [] if all(o and (asks or all(map(_tight, c.words))) for o, c in zip(shown, chunks)) else whole
    if not labelled and not any(_tight(w) for c in chunks for w in c.words):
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


def _usable(piece: str) -> bool:
    """Can this be masked by itself? It is then also masked wherever else it occurs."""
    if len(piece) < 3 or not any(c.isalnum() for c in piece):
        return False
    if piece.isdigit():
        return len(piece) >= 6  # a port or a count stands in a hundred other places
    return not (piece.isalpha() and piece.islower() and (_tight(piece) or _common(piece) or piece in _ALSO_NAMES))


def narrow(item: str, typ: str, contact: tuple[re.Pattern, ...] = ()) -> list[tuple[int, int]]:
    """(start, end) of what to mask in `item`: [(0, len(item))] for all of it, [] for nothing.

    `contact`: patterns of emails and phone numbers, which get a placeholder of their own."""
    whole = [(0, len(item))]
    if "[[" in item:
        return whole
    parts: list[tuple[int, int]] = []
    for line in re.finditer(r"[^\r\n]+", item):
        a, b = line.span()
        labelled, kind = False, typ
        while m := _LABEL.match(item, a, b):
            if _is_label(m["label"]):
                pass
            elif m["op"] == "=" and " " not in m["label"]:
                parts.append(m.span("label"))  # ACME_USER=reader: the name can be private too
            else:
                break
            a, labelled = m.end(), True
            if m["op"] == "=":  # a setting's value is a value, also when it is made of ordinary words
                kind = "OTHER"
        held = sorted(m.span() for p in contact for m in p.finditer(item, a, b))
        for s, e in held:
            if s < a:
                continue
            parts += _body(item, a, s, kind, labelled) + [(s, e)]
            a = e
        parts += _body(item, a, b, kind, labelled)
    if not all(_usable(item[s:e]) for s, e in parts):
        return whole
    if len(parts) == 1 and not _TOKEN.search(item[:parts[0][0]] + " " + item[parts[0][1]:]):
        return whole  # only punctuation around it
    return parts
