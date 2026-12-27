# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller onedir spec for AegisMCP (GUI AegisMCP.exe + console aegis-cli.exe)."""

from pathlib import Path
from PyInstaller.utils.hooks import (
    collect_data_files,
    collect_dynamic_libs,
    collect_submodules,
    copy_metadata,
)

ROOT = Path(SPECPATH).resolve().parent

mcp_datas = collect_data_files("mcp")
mcp_binaries = collect_dynamic_libs("mcp")
mcp_hidden = collect_submodules(
    "mcp",
    filter=lambda name: not name.startswith("mcp.cli"),
    on_error="ignore",
)

meta_datas = []
for pkg in (
    "numpy",
    "scipy",
    "pandas",
    "scikit-learn",
    "joblib",
    "threadpoolctl",
    "psutil",
    "mcp",
    "pydantic",
    "pydantic-settings",
):
    meta_datas += copy_metadata(pkg)

common_datas = [
    (str(ROOT / "ui"), "ui"),
    (str(ROOT / "config"), "config"),
    (str(ROOT / "data" / "manifest.json"), "data"),
    (str(ROOT / "docs" / "Preview_EN.html"), "."),
    (str(ROOT / "packaging" / "icon" / "aegis.png"), "icon"),
    (str(ROOT / "src" / "aegis_app" / "ui_kit" / "tokens.json"), "aegis_app/ui_kit"),
] + mcp_datas + meta_datas

common_hidden = list(
    dict.fromkeys(
        mcp_hidden
        + [
            "aegis.worker",
            "aegis.service",
            "aegis.logs",
            "aegis.credentials",
            "aegis.privacy",
            "aegis.public_help",
            "aegis.demo",
            "aegis.custom_data",
            "aegis.providers",
            "aegis.mcp_client",
            "aegis.behavior",
            "aegis.checklists",
            "aegis.exploratory",
            "aegis.cli",
            "aegis.ingestion",
            "aegis.study",
            "aegis.models",
            "aegis.features",
            "aegis.evaluation",
            "aegis.ranking",
            "aegis.robustness",
            "aegis.explain",
            "aegis.cases",
            "aegis.store",
            "aegis.investigator",
            "aegis.mcp_tools",
            "aegis.export",
            "aegis.score",
            "aegis.preflight",
            "pydantic_settings",
            "sklearn.utils._cython_blas",
            "sklearn.neighbors._typedefs",
            "sklearn.neighbors._quad_tree",
            "sklearn.tree._utils",
            "sklearn.utils._typedefs",
            "sklearn.utils._heap",
            "sklearn.utils._sorting",
            "sklearn.utils._vector_sentinel",
        ]
    )
)

common_excludes = [
    "mcp.cli",
    "tkinter",
    "matplotlib",
    "IPython",
    "jupyter",
    "pytest",
    "PyQt6.QtWebEngineCore",
    "PyQt6.QtWebEngineWidgets",
    "PyQt6.QtWebEngineQuick",
    "PyQt6.Qt3DCore",
    "PyQt6.Qt3DRender",
    "PyQt6.Qt3DInput",
    "PyQt6.Qt3DLogic",
    "PyQt6.Qt3DExtras",
    "PyQt6.QtQuick",
    "PyQt6.QtQuickWidgets",
    "PyQt6.QtQml",
    "PyQt6.QtMultimedia",
    "PyQt6.QtMultimediaWidgets",
    "PyQt6.QtBluetooth",
    "PyQt6.QtPdf",
    "PyQt6.QtPdfWidgets",
]

a_gui = Analysis(
    [str(ROOT / "desktop.py")],
    pathex=[str(ROOT / "src")],
    binaries=mcp_binaries,
    datas=common_datas,
    hiddenimports=common_hidden,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=common_excludes,
    noarchive=False,
)

a_cli = Analysis(
    [str(ROOT / "run.py")],
    pathex=[str(ROOT / "src")],
    binaries=mcp_binaries,
    datas=common_datas,
    hiddenimports=common_hidden,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=common_excludes + ["PyQt6"],
    noarchive=False,
)

def _strip_third_party_tests(entries):
    return [e for e in entries if "/tests/" not in e[0].replace("\\", "/")]


a_gui.datas = _strip_third_party_tests(a_gui.datas)
a_cli.datas = _strip_third_party_tests(a_cli.datas)

MERGE((a_gui, "AegisMCP", "AegisMCP"), (a_cli, "aegis-cli", "aegis-cli"))

pyz_gui = PYZ(a_gui.pure)
pyz_cli = PYZ(a_cli.pure)

exe_gui = EXE(
    pyz_gui,
    a_gui.scripts,
    [],
    exclude_binaries=True,
    name="AegisMCP",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    icon=str(ROOT / "packaging" / "icon" / "aegis.ico"),
    version=str(ROOT / "packaging" / "version_info.txt"),
    manifest=str(ROOT / "packaging" / "AegisMCP.manifest"),
)

exe_cli = EXE(
    pyz_cli,
    a_cli.scripts,
    [],
    exclude_binaries=True,
    name="aegis-cli",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    icon=str(ROOT / "packaging" / "icon" / "aegis.ico"),
    version=str(ROOT / "packaging" / "version_info.txt"),
    manifest=str(ROOT / "packaging" / "AegisMCP.manifest"),
)

coll = COLLECT(
    exe_gui,
    a_gui.binaries,
    a_gui.datas,
    exe_cli,
    a_cli.binaries,
    a_cli.datas,
    strip=False,
    upx=False,
    name="AegisMCP",
)
