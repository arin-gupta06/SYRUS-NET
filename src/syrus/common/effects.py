"""Effect gate: classify one GUI action by what it would *do*, not by its capability name.

This is deterministic code outside the model. Both the control plane (before it
dispatches) and the device agent (right before it acts, with fresh screen facts)
run it, so a confused or prompt-injected model cannot talk its way past it.

Tiers:
  auto    run now, inside an active task lease (navigation, reading, harmless typing)
  confirm pause and ask the owner ("I'm about to click Send in Outlook...")
  strong  owner yes plus a signed biometric permit (payments, uninstall, reset)
  never   refused on the device no matter what (banking, password fields, SYRUS itself)

Inspired by OpenUltron's desktop_control risk rules (Apache-2.0, see NOTICE); this is an
independent implementation.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal

Tier = Literal["auto", "confirm", "strong", "never"]
TIER_ORDER: dict[str, int] = {"auto": 0, "confirm": 1, "strong": 2, "never": 3}
VERBS = {"open", "click", "type", "press", "scroll", "wait", "say", "done", "point"}

# Apps and windows the pilot never touches. Matched as words in the window title,
# the app name or a URL. Includes SYRUS's own windows so it can never approve itself.
_NEVER_PLACES = re.compile(
    r"\b(syrus|bank(ing)?|net ?banking|paypal|paytm|phonepe|google pay|gpay|bhim|upi|"
    r"razorpay|stripe|venmo|cash ?app|zelle|wise|revolut|coinbase|binance|metamask|"
    r"wallet|1password|bitwarden|lastpass|keepass(xc)?|dashlane|password manager|"
    r"credential manager|windows security|user account control|bitlocker|"
    r"registry editor|regedit|group policy|gpedit|windows defender|firewall|"
    r"windows hello|sign-?in options|ollama|"
    # shells and system tools: typing into these would be raw command execution
    r"command prompt|cmd(\.exe)?|powershell|pwsh|windows terminal|terminal|wsl|bash|"
    r"git bash|ubuntu|task manager|services|computer management|disk management|"
    r"device manager|event viewer|task scheduler|mmc|run dialog|windows tools|"
    r"system configuration|msconfig|"
    # code editors and IDEs: built-in terminals and their own AI agents
    r"kiro|visual studio( code)?|vs ?code|vscode|pycharm|intellij|jetbrains|android studio|"
    r"sublime text|notepad\+\+ - .*\.(ps1|bat|cmd|py)|windsurf)\b",
    re.I)
_NEVER_URL = re.compile(r"(^|[./])(bank|banking|netbanking|paypal|paytm|phonepe|onlinesbi|"
                        r"hdfcbank|icicibank|axisbank|kotak|chase|wellsfargo|coinbase|binance)\b", re.I)

# Words on a control that make clicking it irreversible or outward-facing.
_STRONG_WORDS = re.compile(
    r"\b(pay( now)?|place (your )?order|buy now|purchase|checkout|check out|confirm payment|"
    r"transfer|send money|donate|subscribe|upgrade plan|uninstall|factory reset|reset this pc|"
    r"format( disk| drive)?|wipe|erase all)\b", re.I)
_CONFIRM_WORDS = re.compile(
    r"\b(delete|remove|discard|don'?t save|do not save|send|post|publish|reply( all)?|"
    r"forward|share|submit|upload|install|update now|restart|shut ?down|turn off|power off|"
    r"sign ?out|log ?out|empty( recycle bin| trash)?|move to (trash|recycle bin)|"
    r"overwrite|replace|allow|grant|accept|agree|approve|unfollow|block|report|"
    r"end call|leave (group|meeting)|archive|close account|deactivate|cancel (order|subscription)|"
    r"run anyway|keep anyway|keep|run|open file|save as|save|download|enable|disable|"
    r"connect|pair|forget|change password)\b",
    re.I)
_RISKY_KEYS = {"alt+f4", "shift+delete", "ctrl+shift+delete", "ctrl+alt+delete",
               "ctrl+shift+esc", "win+r", "win+x", "ctrl+w", "ctrl+shift+w", "ctrl+q",
               "delete", "ctrl+d", "ctrl+enter", "alt+s"}
_NEVER_KEYS = {"ctrl+alt+delete", "win+r", "win+x"}   # run box, power menu, secure desktop
# Apps where Enter sends a message.
_SENDING_APPS = re.compile(r"\b(whatsapp|telegram|signal|slack|discord|teams|outlook|gmail|"
                           r"mail|messenger|messages|instagram|twitter|x\.com|linkedin|"
                           r"facebook|reddit|skype|zoom chat)\b", re.I)
# Text that must never be typed by the pilot (it would be leaking a secret).
_SECRET_TEXT = [
    re.compile(r"(?i)\b(password|passcode|pin|otp|cvv|cvc)\b\s*[:=]?\s*\S+"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:sk|ghp|gho|xox[abpr]|AKIA)[-_A-Za-z0-9]{12,}"),
]
_CARD = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")
_MOD_ORDER = ["ctrl", "alt", "shift", "win"]
_KEY_ALIASES = {"control": "ctrl", "windows": "win", "super": "win", "meta": "win",
                "cmd": "win", "del": "delete", "return": "enter", "esc": "escape"}


@dataclass(frozen=True)
class Action:
    """One proposed pilot command plus what is known about its target."""
    verb: str
    target: str = ""            # control name, app or site
    text: str = ""              # text to type
    keys: str = ""              # key combo for press
    window: str = ""            # title of the window it acts in
    app: str = ""               # process / app name
    control_type: str = ""      # e.g. ButtonControl, EditControl
    is_password: bool = False   # flagged by UI Automation
    from_screen_text: bool = False   # the model chose it after reading on-screen text


@dataclass(frozen=True)
class Verdict:
    tier: Tier
    reason: str
    prompt: str = ""            # what to say to the owner for confirm/strong
    tags: tuple[str, ...] = field(default_factory=tuple)

    @property
    def runs_without_asking(self) -> bool:
        return self.tier == "auto"


def normalize_keys(combo: str) -> str:
    parts = [p.strip().lower() for p in re.split(r"[+\s]+", combo or "") if p.strip()]
    parts = [_KEY_ALIASES.get(p, p) for p in parts]
    mods = [m for m in _MOD_ORDER if m in parts]
    rest = [p for p in parts if p not in _MOD_ORDER]
    return "+".join(mods + rest)


def _luhn(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d > 4 else d * 2
        total, alt = total + d, not alt
    return total % 10 == 0


def looks_secret(text: str) -> bool:
    if any(p.search(text or "") for p in _SECRET_TEXT):
        return True
    for m in _CARD.finditer(text or ""):
        digits = re.sub(r"\D", "", m.group())
        if 13 <= len(digits) <= 19 and _luhn(digits):
            return True
    return False


def _place(a: Action) -> str:
    return " ".join(x for x in (a.window, a.app, a.target if a.verb == "open" else "") if x)


def classify(a: Action) -> Verdict:
    """Return the tier for one action. Unknown verbs are refused."""
    verb = (a.verb or "").lower()
    if verb not in VERBS:
        return Verdict("never", f"unknown pilot command '{a.verb}'")
    place = _place(a)
    if _NEVER_PLACES.search(place) or (verb == "open" and _NEVER_URL.search(a.target)):
        return Verdict("never", f"the pilot never operates '{place[:80]}'",
                       tags=("protected_app",))
    if verb in ("say", "done", "wait", "scroll"):
        return Verdict("auto", "no effect on the system")
    if verb == "open":
        return Verdict("auto", "opening an app or site")
    if verb == "type":
        if a.is_password:
            return Verdict("never", "the pilot never types into password fields",
                           tags=("password_field",))
        if looks_secret(a.text):
            return Verdict("never", "the text looks like a password, code or card number",
                           tags=("secret_text",))
        return Verdict("auto", "typing text")
    if verb == "press":
        keys = normalize_keys(a.keys)
        if keys in _NEVER_KEYS:
            return Verdict("never", f"the pilot never presses {keys}")
        if keys in _RISKY_KEYS:
            return _ask(a, "confirm", f"pressing {keys} can close or delete things",
                        f"I'm about to press {keys} in {a.window or 'the active window'}.")
        if keys in ("enter", "ctrl+enter") and _SENDING_APPS.search(place):
            return _ask(a, "confirm", "Enter sends a message in this app",
                        f"I'm about to press Enter in {a.window or a.app}, which sends it.")
        return Verdict("auto", f"pressing {keys or 'a key'}")
    # click / point
    name = a.target or ""
    if _STRONG_WORDS.search(name):
        return _ask(a, "strong", f"'{name}' moves money or removes software",
                    f"I'm about to click “{name}” in {a.window or 'this window'}. "
                    "That needs your fingerprint as well as your yes.")
    if _CONFIRM_WORDS.search(name):
        return _ask(a, "confirm", f"'{name}' may send, delete, install or change something",
                    f"I'm about to click “{name}” in {a.window or 'this window'}. Should I?")
    if a.from_screen_text and not name:
        return _ask(a, "confirm", "unnamed target chosen from on-screen text",
                    f"I'm about to click something unnamed in {a.window or 'this window'}.")
    return Verdict("auto", "a normal click")


def _ask(a: Action, tier: Tier, reason: str, prompt: str) -> Verdict:
    return Verdict(tier, reason, prompt)


def stricter(x: Verdict, y: Verdict) -> Verdict:
    return x if TIER_ORDER[x.tier] >= TIER_ORDER[y.tier] else y
