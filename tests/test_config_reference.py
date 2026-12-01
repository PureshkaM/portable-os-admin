"""Справочник конфигурации должен описывать всё, что есть в программе.

Документация, которую никто не проверяет, расходится с кодом за две недели, и
дальше вредит: администратор читает про поле, которого нет, или не находит
того, которое есть. Поэтому полнота `docs/CONFIGURATION.md` — не вопрос
добросовестности, а тест.
"""
from __future__ import annotations

import dataclasses
import pathlib
import re

from portable_os_admin.config.schema import InstallConfig

#: Справочник вынесен из обзорного README. Проверяется только этот файл:
#: упоминание поля в архитектуре или истории не заменяет его описания.
_REFERENCE = pathlib.Path(__file__).resolve().parents[1] / "docs" / "CONFIGURATION.md"


def _reference_text() -> str:
    return _REFERENCE.read_text(encoding="utf-8")


def _fields(cls, prefix: str = "") -> list[str]:
    """Все поля конфигурации точечными именами: `kiosk.hidden_launchers`."""
    names: list[str] = []
    for field in dataclasses.fields(cls):
        default = None
        if field.default is not dataclasses.MISSING:
            default = field.default
        elif field.default_factory is not dataclasses.MISSING:  # type: ignore[misc]
            default = field.default_factory()  # type: ignore[misc]
        if dataclasses.is_dataclass(type(default)):
            names += _fields(type(default), f"{prefix}{field.name}.")
        else:
            names.append(f"{prefix}{field.name}")
    return names


def test_every_configuration_field_is_documented():
    text = _reference_text()
    missing = [name for name in _fields(InstallConfig) if f"`{name}`" not in text]

    assert not missing, (
        "в docs/CONFIGURATION.md нет описания полей: " + ", ".join(missing)
        + ".\nЛибо опишите их, либо уберите из схемы — незадокументированное "
        "поле администратор не найдёт."
    )


def test_the_reference_does_not_describe_fields_that_no_longer_exist():
    """Обратная сторона: удалённое поле должно исчезнуть и из справочника."""
    text = _reference_text()
    known = set(_fields(InstallConfig))
    # Имена в таблицах: строки вида `| `поле` | тип |`.
    documented = set(re.findall(r"^\| `([a-z_][a-z0-9_.]*)` \|", text, re.M))

    stale = sorted(documented - known)
    assert not stale, "справочник описывает несуществующие поля: " + ", ".join(stale)


def test_the_reference_describes_validation_and_installation():
    """Важная оговорка: установка выполняется не этим файлом.

    Без неё администратор решит, что программа передаёт конфигурацию штатному
    установщику дистрибутива, и будет искать в ней возможности kickstart.
    """
    text = _reference_text()

    assert "kickstart" in text and "для внешней проверки" in text.lower()
    assert "dnf --installroot" in text


def test_the_reference_admits_what_cannot_be_configured_yet():
    """Список зашитого — часть справочника, а не умолчание.

    Администратор должен узнать про предел из документации, а не наткнувшись
    на него посреди работы.
    """
    text = _reference_text()

    assert "Чего пока нельзя задать" in text
    assert "system_tasks" in text.split("Чего пока нельзя задать")[1]


def test_every_field_has_a_human_label():
    """В таблице отличий сырое имя поля читается как недоделка.

    Так и было: новые поля показывались как `localisation.locale` рядом с
    «Архитектура носителя».
    """
    from portable_os_admin.config.schema import FIELD_LABELS

    unlabelled = [
        name for name in _fields(InstallConfig)
        if name not in FIELD_LABELS and not name.startswith("validation_")
    ]
    assert not unlabelled, "нет подписей для полей: " + ", ".join(unlabelled)
