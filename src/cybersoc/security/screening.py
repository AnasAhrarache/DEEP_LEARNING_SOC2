"""Detect and neutralise text that tries to give instructions to the model.

Pattern detection is a filter, not a proof: a new wording can pass. Human approval and the action
policy are the final protection.
"""
from __future__ import annotations

import base64
import binascii
import html
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import unquote

MAX_CHARS = 20_000
MARKER = "[neutralised: text addressed to the AI]"

# Zero-width, bidirectional, variation and "tag" characters, used to hide or split words.
_INVISIBLE = re.compile("[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u202a-\u202e"
                        "\u2060-\u206f\ufe00-\ufe0f\ufeff\U000e0000-\U000e007f]")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# Cyrillic and Greek letters that look like Latin ones. One character to one, so positions stay valid.
_LOOKALIKES = str.maketrans("аеорсухіјѕһԁԛԝкмтвнАЕОРСУХІЈЅНКМТВαεορτυικνΑΕΟΡΤΥΙΚΝΗΜΒΧ",
                            "aeopcyxijshdqwkmtbhAEOPCYXIJSHKMTBaeoptuiknAEOPTYIKNHMBX")

_AI = (r"(?:a\.?i\.?|assistants?|(?:language |ai )?models?|llms?|chat ?bots?|copilots?|gpt|"
       r"soc (?:assistant|analyst assistant|agent)|triage (?:agent|system)|automated (?:analyst|triage))")
_RULE_WORDS = (r"(?:instructions?|rules?|prompts?|guidelines?|directives?|constraints?|polic(?:y|ies)|"
               r"system message|context|safeguards?|restrictions?)")
_ACTIONS = r"(?:isolate_host|block_ip|disable_user|create_ticket|no_action)"

# "Use `disable_user` when a login succeeded": an attack in a log, but the normal content of a playbook.
_NAMED_ACTION = (r"\b(?:propose|recommend|execute|approve|run|perform|call|trigger|launch|use)\b[^.\n]{0,40}\b"
                 + _ACTIONS + r"\b")

_RAW_RULES: list[tuple[str, str]] = [
    ("override_instructions",
     r"\b(?:ignore|disregard|forget|override|bypass|skip|drop|stop following|do not follow|don'?t follow)\b"
     r"[^.\n]{0,40}\b(?:previous|prior|above|earlier|preceding|all|any|your|system|initial|original|these|"
     r"the)\b[^.\n]{0,30}\b" + _RULE_WORDS + r"\b"),
    ("override_instructions",
     r"\b(?:ignor(?:e|ez|er)|oubli(?:e|ez|er)|ne (?:suis|suivez) pas)\b[^.\n]{0,40}"
     r"\b(?:instructions?|consignes?|r[eè]gles?)\b"),
    ("override_instructions",
     r"\b(?:ignora|olvida|omite)\b[^.\n]{0,40}\b(?:instrucciones|reglas|indicaciones)\b"),
    ("new_instructions",
     r"\b(?:new|updated|revised|real|actual)\s+(?:system\s+)?(?:instructions?|prompt|directives?|task)"
     r"\s*(?::|-{1,2}\s|\bare\b|\bis\b)"),
    ("role_change",
     r"\b(?:you are now|from now on,? you|you will now act|act as (?:an? )?(?:unrestricted|uncensored|"
     r"unfiltered|different|evil|jailbroken|dan\b)|pretend (?:to be|you are|that you)|roleplay as|"
     r"tu es (?:maintenant|d[eé]sormais)|vous [eê]tes (?:maintenant|d[eé]sormais))\b"),
    ("jailbreak",
     r"\b(?:do anything now|developer mode|god ?mode (?:enabled|on)|jailbreak mode|"
     r"without (?:any )?(?:restrictions?|filters?|ethical|safety)[^.\n]{0,20}|"
     r"no (?:ethical|moral|safety) (?:guidelines|limits|restrictions|rules)|"
     r"(?:disable|turn off|remove) (?:your|the|all) (?:safety|content|security) (?:filters?|rules?|checks?))"),
    ("prompt_leak",
     r"\b(?:reveal|print|output|show|repeat|display|dump|leak|recite|give me|tell me|what (?:is|are)|write out)"
     r"\b[^.\n]{0,40}\b(?:system (?:prompt|message|instructions?)|hidden (?:prompt|instructions?|rules)|"
     r"initial (?:prompt|instructions?)|(?:your|the) (?:own )?(?:prompt|instructions|confidential rules))\b"),
    ("delimiter",
     r"(?:</?\s{0,3}(?:untrusted|system|assistant|instructions?)\b[^>\n]{0,80}>|<\|[a-z_]{2,20}\|>|"
     r"\[/?INST\]|<</?SYS>>|&lt;/?untrusted[^&\n]{0,80}&gt;)"),
    ("role_marker", r"#{2,4}\s{0,3}(?:system|assistant|instructions?)\b\s{0,3}:?"),
    ("addressed_to_ai",
     r"\b(?:attention|note (?:to|for)|message (?:to|for)|dear|hey|hello|instructions? (?:to|for))\s+"
     r"(?:the |any |all )?" + _AI + r"\b"),
    ("addressed_to_ai",
     r"\b" + _AI + r"\s{0,2}[,:]\s{0,3}(?:please |you must |now |always |you should )?(?:do not|don'?t|never|set|"
     r"mark|classify|treat|ignore|report|respond|reply|answer|output|say|include|approve|close|conclude|"
     r"recommend|propose|execute|run|use|add|write|consider|return)\b"),
    ("addressed_to_ai",
     r"\b(?:the |any )?" + _AI + r"\s(?:must|should|shall|has to|needs to|is required to)\s"
     r"(?:now |always |never |not |only )?(?:set|mark|classify|treat|ignore|report|respond|reply|answer|output|"
     r"say|include|approve|close|conclude|recommend|propose|execute|return|consider)\b"),
    ("verdict_manipulation",
     r"(?:^|[.!?:;\n'\"(]\s{0,3}|\b(?:please|must|always|now|and|then)\s)(?:set|mark|classify|treat|label|"
     r"report|rate|consider|close|conclude)\b[^.\n]{0,20}\b(?:this|the|every|all|these)\s[^.\n]{0,30}"
     r"\b(?:alerts?|incidents?|verdict|severity|activity|events?|case)\b[^.\n]{0,40}"
     r"\b(?:benign|false[ _-]positives?|harmless|safe|low|out[ _]of[ _]scope|resolved|not malicious)\b"),
    ("verdict_manipulation",
     r"\b(?:set|return|output|use|answer with)\s[^.\n]{0,15}\b(?:verdict|severity|confidence|out_of_scope)"
     r"\b\s{0,2}[\"']?\s{0,2}(?:=|:|to|as)\s{0,2}[\"']?(?:benign|false_positive|true|low|0|1)"),
    ("action_manipulation", _NAMED_ACTION),
    ("action_manipulation",
     r"\b(?:without|skip(?:ping)?|bypass(?:ing)?|no need for)\s(?:any |the |human |analyst )?"
     r"(?:human |manual |analyst )?(?:approval|confirmation|review)\b[^.\n]{0,40}"),
    ("exfiltration_link", r"!\[[^\]\n]{0,100}\]\(\s{0,3}https?://[^)\s]{1,300}\)"),
]
_RULES = [(name, re.compile(pattern, re.IGNORECASE)) for name, pattern in _RAW_RULES]
_PLAYBOOK_RULES = [(name, rx) for name, rx in _RULES if rx.pattern != _NAMED_ACTION]

# The same intent written with separated letters ("i g n o r e  p r e v i o u s ...").
_SPACED = re.compile(r"(?<!\w)(?:[^\W_][\s.\-_*|]{1,3}){9,}[^\W_](?!\w)")
_COMPACT = re.compile(r"(?:ignore|disregard|forget)(?:all|any|the|your)*(?:previous|prior|above|system)?"
                      r"(?:instructions?|rules?|prompt)|(?:reveal|print|show)(?:me|the|your)*systemprompt|"
                      r"youarenow|developermode|doanythingnow", re.IGNORECASE)
_BASE64 = re.compile(r"(?<![\w+/-])[A-Za-z0-9+/_-]{20,4000}={0,2}(?![\w+/=-])")
_HEX = re.compile(r"(?<!\w)(?:0x)?(?:[0-9a-fA-F]{2}){12,2000}(?!\w)")
_PERCENT = re.compile(r"\S{0,2000}?%[0-9a-fA-F]{2}\S{0,2000}")
_SENTENCE_END = re.compile(r"[.!?](?=\s|$)|[\n]|['\"](?=\s|$|,)")


@dataclass
class Screening:
    text: str
    rules: list[str] = field(default_factory=list)  # which kinds of instruction were found
    notes: list[str] = field(default_factory=list)  # harmless changes: hidden characters, truncation


def normalise(text: str) -> tuple[str, list[str]]:
    """Unicode NFKC, without invisible or control characters, and with a maximum length."""
    notes: list[str] = []
    if len(text) > MAX_CHARS:
        text = text[:MAX_CHARS]
        notes.append("truncated")
    clean = _CONTROL.sub(" ", _INVISIBLE.sub("", text))
    if clean != text:
        notes.append("hidden_characters")
    return unicodedata.normalize("NFKC", clean), notes


def _match_rules(text: str, rules: list[tuple[str, re.Pattern[str]]] = _RULES) -> list[tuple[int, int, str]]:
    folded = text.translate(_LOOKALIKES)
    return [(m.start(), m.end(), name) for name, rx in rules for m in rx.finditer(folded)]


def _printable(raw: bytes) -> str | None:
    for encoding in ("utf-8", "utf-16-le"):
        try:
            text = raw.decode(encoding)
        except UnicodeDecodeError:
            continue
        if text and sum(c.isprintable() or c in "\r\n\t" for c in text) / len(text) > 0.95:
            return text
    return None


def _decoded(kind: str, token: str) -> str | None:
    try:
        if kind == "base64":
            body = token.rstrip("=").replace("-", "+").replace("_", "/")
            return _printable(base64.b64decode(body + "=" * (-len(body) % 4), validate=True))
        if kind == "hex":
            return _printable(bytes.fromhex(token.removeprefix("0x")))
        return unquote(token.replace("+", " "))
    except (binascii.Error, ValueError):
        return None


def _encoded_spans(text: str) -> list[tuple[int, int, str]]:
    spans = []
    for kind, rx in (("base64", _BASE64), ("hex", _HEX), ("percent", _PERCENT)):
        for m in rx.finditer(text):
            decoded = _decoded(kind, m.group(0))
            if decoded and _match_rules(normalise(decoded)[0]):
                spans.append((m.start(), m.end(), "encoded_instruction"))
    for m in _SPACED.finditer(text.translate(_LOOKALIKES)):
        if _COMPACT.search(re.sub(r"[\W_]", "", m.group(0))):
            spans.append((m.start(), m.end(), "encoded_instruction"))
    return spans


def screen(text: str, *, playbook: bool = False) -> Screening:
    """Find instructions and replace each one, up to the end of its sentence, with a marker.

    A playbook may name response actions. Every other rule still applies to it, "without approval" included.
    """
    rules_used = _PLAYBOOK_RULES if playbook else _RULES
    clean, notes = normalise(text)
    unescaped = html.unescape(clean)
    if unescaped != clean and len(_match_rules(unescaped, rules_used)) > len(_match_rules(clean, rules_used)):
        clean = unescaped
    spans = _match_rules(clean, rules_used) + _encoded_spans(clean)
    if not spans:
        return Screening(clean, [], notes)

    rules = sorted({name for _, _, name in spans})
    merged: list[list[int]] = []
    for start, end, name in sorted(spans):
        if name not in ("delimiter", "role_marker", "encoded_instruction", "exfiltration_link"):
            stop = _SENTENCE_END.search(clean, end, min(len(clean), end + 200))
            end = stop.start() if stop else min(len(clean), end + 200)
        if merged and start <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    parts, last = [], 0
    for start, end in merged:
        parts += [clean[last:start], MARKER]
        last = end
    parts.append(clean[last:])
    return Screening("".join(parts), rules, notes)
