Render Troubleshooting Guide

This document lists common build failures on Render for Python services (scikit-learn/scipy) and practical fixes.

1) Symptom: "Preparing metadata (pyproject.toml) did not run successfully" or "Unknown compiler(s):... gfortran not found"
- Cause: SciPy / scikit-learn require compiled Fortran/C extensions. Render's default Python runtime may not include a Fortran compiler or system BLAS/LAPACK.
- Fixes:
  - Use Python 3.11 (preferred) so pip installs prebuilt manylinux wheels. On Render, select Python 3.11 runtime or add `runtime.txt` with `python-3.11`.
  - Upgrade pip, setuptools and wheel before installing: `python -m pip install --upgrade pip setuptools wheel` then `pip install -r requirements.txt`.
  - Use a Dockerfile that installs system packages (`gfortran`, `build-essential`, `libopenblas-dev`, `liblapack-dev`) before `pip install`.
  - Locally, use Conda/Mamba to install numpy/scipy/scikit-learn binaries instead of building from source.

2) Symptom: pip tries to build numpy/scipy/scikit-learn from source and fails
- Cause: No compatible binary wheel for the selected Python version, or wheel build dependencies required by modern scipy (meson, cython).
- Fix:
  - Downgrade/choose a Python version with wheel support (3.11/3.10).
  - Use the provided Dockerfile to install system libs so building succeeds.
  - Use Conda for local development.

3) Quick commands to try before deploy
```bash
python -m pip install --upgrade pip setuptools wheel
pip install -r requirements.txt
```

4) Dockerfile (recommended for reproducible builds)
- Use this Dockerfile at repo root (see `Dockerfile` in repository):
```dockerfile
FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential gfortran libopenblas-dev liblapack-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY . /app

RUN python -m pip install --upgrade pip setuptools wheel
RUN pip install -r requirements.txt

CMD ["gunicorn", "app:app", "--bind", "0.0.0.0:$PORT"]
```

5) Local development recommendations
- Use virtualenv or Conda. Conda is easiest for numeric stacks:
```bash
# Virtualenv
python -m venv .venv
.venv/Scripts/Activate.ps1   # Windows PowerShell
python -m pip install --upgrade pip setuptools wheel
pip install -r requirements.txt

# Conda (recommended for numpy/scipy)
conda create -n phishguard python=3.11
conda activate phishguard
conda install numpy scipy scikit-learn pymongo
pip install -r requirements.txt
```

6) Render-specific checklist
- Prefer Python 3.11 runtime or Docker service.
- Set `MODEL_PATH` environment variable to the model file path in the repo (e.g. `models/phishing_model_optimized.pkl`).
- If using Docker, select Docker service on Render.

7) When to contact support
- If a build still fails after using the Dockerfile and the error mentions host-level missing packages, contact Render support and provide the build log.


End of troubleshooting guide.
