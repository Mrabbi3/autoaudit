"""Deterministic reconnaissance: what is in the repo, before any model call."""

from __future__ import annotations

import json
import re
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any

from .repo import RepoFS

LANG_BY_EXT = {
    ".py": "Python", ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript", ".jsx": "JavaScript",
    ".ts": "TypeScript", ".tsx": "TypeScript", ".go": "Go", ".rs": "Rust", ".java": "Java", ".kt": "Kotlin",
    ".rb": "Ruby", ".php": "PHP", ".cs": "C#", ".c": "C", ".h": "C", ".cpp": "C++", ".cc": "C++", ".hpp": "C++",
    ".swift": "Swift", ".m": "Objective-C", ".scala": "Scala", ".sh": "Shell", ".bash": "Shell", ".sql": "SQL",
    ".tf": "HCL", ".hcl": "HCL", ".vue": "Vue", ".svelte": "Svelte", ".dart": "Dart", ".ex": "Elixir", ".exs": "Elixir",
    ".sol": "Solidity", ".lua": "Lua", ".r": "R", ".jl": "Julia", ".f90": "Fortran", ".html": "HTML", ".css": "CSS",
    ".yaml": "YAML", ".yml": "YAML",
}
CODE_LANGS = {l for l in LANG_BY_EXT.values() if l not in {"HTML", "CSS", "YAML"}}

FRAMEWORK_HINTS = {
    "flask": "Flask", "django": "Django", "fastapi": "FastAPI", "starlette": "Starlette", "express": "Express",
    "next": "Next.js", "react": "React", "vue": "Vue", "@nestjs/core": "NestJS", "koa": "Koa", "fastify": "Fastify",
    "hono": "Hono", "gin-gonic/gin": "Gin", "labstack/echo": "Echo", "gofiber/fiber": "Fiber", "spring-boot": "Spring Boot",
    "rails": "Rails", "sinatra": "Sinatra", "laravel/framework": "Laravel", "actix-web": "Actix", "axum": "Axum",
    "sqlalchemy": "SQLAlchemy", "prisma": "Prisma", "mongoose": "Mongoose", "@supabase/supabase-js": "Supabase",
    "stripe": "Stripe", "openai": "OpenAI SDK", "anthropic": "Anthropic SDK", "@anthropic-ai/sdk": "Anthropic SDK",
    "torch": "PyTorch", "tensorflow": "TensorFlow", "jax": "JAX", "langchain": "LangChain", "celery": "Celery",
    "boto3": "AWS SDK", "pydantic": "Pydantic", "electron": "Electron", "react-native": "React Native",
}

INFRA_GLOBS = {
    "Dockerfile": "Docker", "docker-compose": "Docker Compose", ".tf": "Terraform", "serverless.yml": "Serverless",
    "vercel.json": "Vercel", "netlify.toml": "Netlify", "render.yaml": "Render", "Procfile": "Heroku-style Procfile",
    "fly.toml": "Fly.io", "app.yaml": "App Engine", "k8s": "Kubernetes", "helm": "Helm", "wrangler.toml": "Cloudflare Workers",
    "cdk.json": "AWS CDK", "template.yaml": "AWS SAM/CloudFormation", ".github/workflows": "GitHub Actions",
    ".gitlab-ci.yml": "GitLab CI", "Jenkinsfile": "Jenkins",
}

TEST_RX = re.compile(r"(^|/)(tests?|__tests__|spec|specs)/|(_test|\.test|\.spec|_spec)\.\w+$|(^|/)test_[^/]+\.py$")
DOC_RX = re.compile(r"\.(md|rst|txt|adoc)$", re.I)


def _git(root: Path, *args: str) -> str:
    try:
        return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, timeout=30).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def _deps(fs: RepoFS) -> dict[str, list[str]]:
    deps: dict[str, list[str]] = {}
    for f in fs.files():
        base = Path(f).name
        try:
            if base == "package.json" and "node_modules" not in f:
                d = json.loads(fs.read_text(f))
                names = list((d.get("dependencies") or {}).keys()) + list((d.get("devDependencies") or {}).keys())
                deps[f] = names
            elif re.match(r"requirements.*\.txt$", base):
                deps[f] = [re.split(r"[<>=!~\[; ]", l.strip())[0] for l in fs.read_text(f).splitlines() if l.strip() and not l.startswith(("#", "-"))]
            elif base == "pyproject.toml":
                txt = fs.read_text(f)
                names = re.findall(r'^\s*"([A-Za-z0-9_.\-]+)\s*(?:[<>=!~\[;]|")', txt, re.M)
                deps[f] = sorted(set(names))
            elif base == "go.mod":
                deps[f] = re.findall(r"^\s*([\w.\-/]+\.[\w.\-/]+)\s+v", fs.read_text(f), re.M)
            elif base == "Cargo.toml":
                deps[f] = re.findall(r"^([A-Za-z0-9_\-]+)\s*=", fs.read_text(f).split("[dependencies]", 1)[-1], re.M)[:80]
            elif base == "Gemfile":
                deps[f] = re.findall(r"gem\s+['\"]([^'\"]+)", fs.read_text(f))
            elif base == "composer.json":
                d = json.loads(fs.read_text(f))
                deps[f] = list((d.get("require") or {}).keys())
            elif base in ("pom.xml", "build.gradle", "build.gradle.kts"):
                deps[f] = re.findall(r"<artifactId>([^<]+)</artifactId>|['\"][\w.\-]+:([\w.\-]+):", fs.read_text(f))[:80]
                deps[f] = [a or b for a, b in deps[f]] if deps[f] and isinstance(deps[f][0], tuple) else deps[f]
        except (ValueError, OSError, json.JSONDecodeError):
            continue
    return deps


def run_recon(root: str | Path) -> dict[str, Any]:
    fs = RepoFS(root)
    files = fs.files()
    langs: Counter[str] = Counter()
    loc_total = 0
    tests, docs = [], []
    largest: list[tuple[int, str]] = []
    for f in files:
        ext = Path(f).suffix.lower()
        lang = LANG_BY_EXT.get(ext)
        if TEST_RX.search(f):
            tests.append(f)
        if DOC_RX.search(f):
            docs.append(f)
        if lang:
            try:
                n = fs.read_text(f).count("\n") + 1
            except (ValueError, OSError):
                continue
            langs[lang] += n
            if lang in CODE_LANGS:
                loc_total += n
                largest.append((n, f))

    deps = _deps(fs)
    all_deps = {d.lower() for names in deps.values() for d in names}
    frameworks = sorted({v for k, v in FRAMEWORK_HINTS.items() if k in all_deps})
    infra = sorted({v for k, v in INFRA_GLOBS.items() if any(k in f for f in files)})
    env_files = [f for f in files if re.search(r"(^|/)\.env(\.[\w-]+)?$", f) and not f.endswith((".example", ".sample", ".template"))]

    readme = next((f for f in files if re.match(r"(?i)^readme(\.\w+)?$", f)), None)
    readme_text = fs.read_text(readme)[:8000] if readme else ""
    top_docs = [f for f in files if "/" not in f and DOC_RX.search(f)]

    root_p = Path(root)
    git = {
        "commit": _git(root_p, "rev-parse", "--short", "HEAD"),
        "last_commit_date": _git(root_p, "log", "-1", "--format=%cs"),
        "first_commit_date": (_git(root_p, "log", "--reverse", "--format=%cs").splitlines() or [""])[0],
        "commit_count": _git(root_p, "rev-list", "--count", "HEAD"),
        "contributors": len(_git(root_p, "shortlog", "-sn", "HEAD").splitlines()),
        "remote": _git(root_p, "config", "--get", "remote.origin.url"),
    }

    return {
        "file_count": len(files),
        "code_loc": loc_total,
        "languages": dict(langs.most_common()),
        "primary_language": next((l for l, _ in langs.most_common() if l in CODE_LANGS), None),
        "dependency_manifests": {k: len(v) for k, v in deps.items()},
        "dependencies_sample": sorted(all_deps)[:120],
        "frameworks": frameworks,
        "infrastructure": infra,
        "test_files": len(tests),
        "test_ratio": round(len(tests) / max(1, len(largest)), 3),
        "docs": top_docs,
        "has_license": any(re.match(r"(?i)^(license|licence|copying)", f) for f in files),
        "has_security_policy": any(re.search(r"(?i)security\.md$", f) for f in files),
        "has_ci": any(f.startswith(".github/workflows/") or f in (".gitlab-ci.yml", "Jenkinsfile", ".circleci/config.yml") for f in files),
        "committed_env_files": env_files,
        "largest_files": [f for _, f in sorted(largest, reverse=True)[:15]],
        "readme_excerpt": readme_text,
        "git": git,
    }
