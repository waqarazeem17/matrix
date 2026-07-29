# PyInstaller spec for matrix.exe.  Build with:  python -m PyInstaller matrix.spec
#
# One file, no console. Everything the monitor needs is bundled; everything it must be
# able to CHANGE without a rebuild stays on disk beside the exe:
#
#   bundled   matrix/web (dashboard assets), ml/common, ml/risk, ml/explain,
#             ml/assistant, ml/anomaly/features, ml/sequence/sequences  -- all stdlib-only
#   on disk   ml/registry.json, ml/*/models/*, .venv-ml
#
# That split is why a retrained model can simply be dropped in next to matrix.exe.
# See matrix/appdir.py for how the two roots are resolved at runtime.

block_cipher = None

a = Analysis(
    ["run.pyw"],
    pathex=["."],
    binaries=[],
    datas=[
        ("matrix/web", "matrix/web"),        # dashboard html/css/js
        ("matrix.ico", "."),                 # so the tray can fall back to it
    ],
    hiddenimports=[
        # Imported lazily or by string, so PyInstaller's static analysis misses them.
        "matrix.collectors.files", "matrix.collectors.network",
        "matrix.collectors.downloads", "matrix.collectors.persistence",
        "matrix.collectors.devices", "matrix.collectors.procs",
        "matrix.collectors.sysmon",
        "ml.common", "ml.common.paths", "ml.common.schemas",
        "ml.common.model_registry", "ml.common.feature_validation",
        "ml.risk.scorer", "ml.risk.config", "ml.explain.explainer",
        "ml.assistant", "ml.assistant.assistant", "ml.assistant.retrieval",
        "ml.assistant.tools", "ml.assistant.provider",
        "ml.anomaly.features", "ml.sequence.sequences",
        "win32timezone",                      # pywin32 pulls this in at runtime only
    ],
    hookspath=[],
    runtime_hooks=[],
    # The ML libraries deliberately do NOT ship inside the exe: inference runs in .venv-ml
    # as a child process. Bundling them would add hundreds of MB for code that never
    # executes in this process.
    excludes=["numpy", "scipy", "sklearn", "lightgbm", "torch", "pandas", "matplotlib",
              "lief", "ember", "IPython", "jupyter", "notebook", "tkinter"],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="matrix",
    icon="matrix.ico",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    # No console: Matrix lives in the tray. A console window at every logon would be
    # the single most annoying thing this program could do.
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
