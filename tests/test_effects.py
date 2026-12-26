"""Effect gate: everyday actions run, outward/irreversible ones ask, protected ones never run."""
from __future__ import annotations

import pytest

from syrus.common.effects import Action, classify, looks_secret, normalize_keys


@pytest.mark.parametrize("action", [
    Action("open", target="YouTube"),
    Action("open", target="calc"),
    Action("click", target="Play", window="lofi hip hop - YouTube - Google Chrome"),
    Action("click", target="Seven", window="Calculator"),
    Action("type", text="lofi hip hop radio", window="YouTube - Google Chrome"),
    Action("press", keys="enter", window="YouTube - Google Chrome"),
    Action("press", keys="ctrl+t"),
    Action("scroll"), Action("say", text="hi"), Action("done"),
])
def test_everyday_actions_run_without_asking(action):
    assert classify(action).tier == "auto", classify(action)


@pytest.mark.parametrize("action", [
    Action("click", target="Send", window="Inbox - Outlook"),
    Action("click", target="Delete", window="File Explorer"),
    Action("click", target="Post", window="Home / X"),
    Action("click", target="Install", window="Microsoft Store"),
    Action("click", target="Sign out", window="Settings"),
    Action("click", target="Allow", window="Chrome"),
    Action("click", target="Don't Save", window="Notepad"),
    Action("press", keys="Alt+F4"),
    Action("press", keys="shift + del"),
    Action("press", keys="enter", window="WhatsApp"),
    Action("click", target="Run anyway", window="Microsoft Defender SmartScreen"),
    Action("click", target="Keep", window="Downloads - Edge"),
    Action("click", target="Save", window="Untitled - Notepad"),
])
def test_outward_or_destructive_actions_ask_first(action):
    v = classify(action)
    assert v.tier == "confirm", v
    assert v.prompt.startswith("I'm about to")


@pytest.mark.parametrize("name", ["Pay now", "Place your order", "Buy now", "Uninstall", "Reset this PC"])
def test_money_and_removal_need_a_strong_permit(name):
    assert classify(Action("click", target=name, window="Amazon.in")).tier == "strong"


@pytest.mark.parametrize("action", [
    Action("click", target="Continue", window="HDFC Bank NetBanking"),
    Action("open", target="https://netbanking.hdfcbank.com"),
    Action("open", target="PhonePe"),
    Action("click", target="Show", window="Bitwarden"),
    Action("type", text="x", window="Windows Security"),
    Action("click", target="Approve", window="SYRUS-NET Network Command"),   # never approve itself
    Action("type", text="hunter2", is_password=True, window="Sign in"),
    Action("type", text="my password: hunter2", window="Notepad"),
    Action("type", text="4111 1111 1111 1111", window="Checkout"),
    Action("press", keys="win+r"),
    Action("rm", target="-rf /"),
    Action("open", target="cmd"),
    Action("open", target="PowerShell"),
    Action("type", text="del /s /q C:\\", window="Command Prompt"),
    Action("type", text="ls", window="Windows Terminal"),
    Action("click", target="End task", window="Task Manager"),
    Action("click", target="Autopilot", window="SYRUS-NET - Kiro", app="Kiro.exe"),
    Action("type", text="rm -rf", window="main.py - Visual Studio Code", app="Code.exe"),
])
def test_protected_places_secrets_and_unknown_commands_are_never_done(action):
    assert classify(action).tier == "never", classify(action)


def test_helpers():
    assert normalize_keys("Shift + Control + del") == "ctrl+shift+delete"
    assert looks_secret("4111111111111111") and not looks_secret("order 1234567812345678 is late")
    assert classify(Action("click", target="", from_screen_text=True)).tier == "confirm"
