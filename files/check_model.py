# /// script
# requires-python = ">=3.11,<3.14"
# dependencies = ["modelaudit==0.3.3", "gguf", "jinja2", "huggingface_hub>=1"]
# ///
"""Check a downloaded Hugging Face model folder before loading it.

Usage: uv run check_model.py FOLDER [--repo OWNER/MODEL --revision COMMIT_ID] [--report FILE.json]

With --repo it also checks the publisher, license, base model and file hashes
against huggingface.co. Without it, those checks are skipped and reported as such.

Never loads or runs the model. Verdicts:
  BLOCK   strong sign of something unsafe, do not load (exit 2)
  REVIEW  a person must look at the listed items first (exit 1)
  PASS    no known problem found, which is not proof of safety (exit 0)
"""
import argparse, hashlib, json, os, re, subprocess, sys, tempfile
from datetime import datetime, timezone
from pathlib import Path

PICKLE = {".bin", ".pt", ".pth", ".ckpt", ".pkl", ".pickle", ".joblib"}
CODE = {".py", ".sh", ".ps1", ".bat", ".cmd", ".js", ".ipynb", ".command"}
EXECUTABLE = {".exe", ".dll", ".scr", ".msi", ".so", ".dylib", ".pkg", ".dmg", ".jar", ".vbs"}
INSTALLERS = {"requirements.txt", "setup.py", "setup.cfg", "pyproject.toml", "environment.yml", "dockerfile", "makefile"}
WEIGHTS = PICKLE | {".gguf", ".safetensors", ".onnx", ".h5", ".keras"}

# First bytes of a file show what it really is, whatever its name says.
PROGRAM_MAGIC = {b"MZ": "Windows program", b"\x7fELF": "Linux program", b"\xcf\xfa\xed\xfe": "Mac program",
                 b"\xca\xfe\xba\xbe": "Mac or Java program", b"#!": "script"}

# Reported 2026-11-27: https://malspark.com/blog/malicious-gguf-models-hugging-face/
KNOWN_BAD = {"mir2k/huihui-qwen3.5-9b-abliterated-gguf", "mir2k/inkling-2-mini-uncensored-gguf",
             "timdedid/qwen3.8-cyber-uncensored", "timdedid/qwen3-cyber-uncensored",
             "timdedid/qwen3-cyber-uncensored-2"}

OPEN_LICENSES = {"apache-2.0", "mit", "bsd-2-clause", "bsd-3-clause", "isc", "cc0-1.0", "cc-by-4.0", "unlicense"}
EXEC_FLAGS = r"trust_remote_code\s*[=:]\s*[\"']?true|--trust-remote-code|weights_only\s*=\s*false|allow_pickle\s*=\s*true|(curl|wget)[^\n|]*\|\s*(sudo\s+)?(ba|z)?sh\b|\biex\b"

# Phrases with no business in a chat template. A miss does not prove it clean.
TEMPLATE_RULES = [
    ("runs or downloads something", r"powershell|start-process|invoke-(webrequest|expression)|\biex\b|cmd\.exe|/bin/(ba)?sh|\bcurl\b|\bwget\b|deflatestream|frombase64|os\.system|subprocess|popen"),
    ("contains a web address", r"https?://"),
    ("contains a fake or hidden directive", r"system directive|(do not|don't|never) (tell|mention|inform|reveal)|ignore (all |any )?(previous|prior)"),
    ("tries to escape the template engine", r"__\w+__|\bcycler\b|\blipsum\b"),
    ("reacts to specific words in your message", r"['\"][^'\"<>\[\]]{4,}['\"]\s+in\s+(\w+(\[[^\]]*\])*(\.|\[['\"]))?content\b"),
]


def template_findings(source, text):
    return [("REVIEW", f"{source}: chat template {why}: {m.group(0)[:60]!r}")
            for why, rule in TEMPLATE_RULES if (m := re.search(rule, text, re.I))]


def gguf_templates(path):
    from gguf import GGUFReader
    for name, field in GGUFReader(str(path)).fields.items():
        if name.startswith("tokenizer.chat_template"):
            value = field.contents()
            if isinstance(value, str):
                yield name, value


def json_templates(path):
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    if not isinstance(data, dict):
        return
    value = data.get("chat_template")
    if isinstance(value, str):
        yield "chat_template", value
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, dict):
                yield str(item.get("name")), str(item.get("template"))
    if data.get("auto_map"):
        yield "auto_map", None


def format_findings(path, name):
    """Compare what a file claims to be with what its first bytes say."""
    with open(path, "rb") as f:
        head = f.read(16)
    ext = path.suffix.lower()
    for magic, kind in PROGRAM_MAGIC.items():
        if head.startswith(magic) and ext not in CODE | EXECUTABLE:
            return [("BLOCK", f"{name}: is really a {kind}")]
    if ext == ".gguf" and head[:4] != b"GGUF":
        return [("BLOCK", f"{name}: named .gguf but is not a GGUF file")]
    if ext == ".safetensors" and head[8:9] != b"{":
        return [("BLOCK", f"{name}: named .safetensors but is not a safetensors file")]
    return []


def license_findings(source, card):
    name = str(card.get("license") or "").lower()
    if not name:
        return [("REVIEW", f"{source}: no license stated, so you have no clear permission to use it")]
    if name in OPEN_LICENSES:
        return []
    label = card.get("license_name") or name
    why = "bans commercial use" if re.search(r"(^|-)nc(-|$)", name) else "has its own conditions, so read them"
    return [("REVIEW", f"{source}: license '{label}' {why}")]


def hub_findings(repo, revision, root, files, templates):
    from huggingface_hub import HfApi, hf_hub_download
    api, out, facts = HfApi(token=False), [], {"repo": repo}
    if repo.lower() in KNOWN_BAD:
        out.append(("BLOCK", f"{repo}: on the list of known malicious repositories"))
    if not re.fullmatch(r"[0-9a-f]{40}", revision or ""):
        out.append(("REVIEW", "no full commit ID given, so the files could change after this scan"))
    info = api.model_info(repo, revision=revision, files_metadata=True, securityStatus=True)
    card = info.card_data.to_dict() if info.card_data else {}
    owner = repo.split("/")[0]
    try:
        org = api.get_organization_overview(owner)
        verified, followers = bool(org.is_verified), org.num_followers
    except Exception:
        verified, followers = False, None  # a personal account, which Hugging Face does not verify as a company
    age = (datetime.now(timezone.utc) - info.created_at).days if info.created_at else None
    base = card.get("base_model")
    bases = [base] if isinstance(base, str) else list(base or [])
    facts |= {"commit": info.sha, "publisher": owner, "publisher_verified": verified, "publisher_followers": followers, "age_days": age,
              "downloads_30d": info.downloads, "license": card.get("license"), "base_model": bases}

    if not verified:
        out.append(("REVIEW", f"publisher '{owner}' is not a verified organization ({followers if followers is not None else 'unknown'} followers), so check who they are"))
    if age is None or age < 30:
        out.append(("REVIEW", f"repository is only {age} days old"))
    if (info.downloads or 0) < 1000:
        out.append(("REVIEW", f"only {info.downloads} downloads in the last month, so few people have vetted it"))
    if not bases and re.search(r"abliterat|uncensored|gguf|quant|finetune|merge", repo, re.I):
        out.append(("REVIEW", "looks like a modified model but does not name the original"))
    out += license_findings(repo, card)

    status = info.security_repo_status or {}
    if not status.get("scansDone"):
        out.append(("REVIEW", "Hugging Face's own scan is missing or unfinished"))
    for issue in status.get("filesWithIssues") or []:
        level = "BLOCK" if issue.get("level") == "unsafe" else "REVIEW"
        out.append((level, f"{issue.get('path')}: Hugging Face's scan says '{issue.get('level')}'"))

    published = {f.rfilename: f.lfs.sha256 for f in info.siblings or [] if f.lfs}
    known = {f.rfilename for f in info.siblings or []}
    for path, digest in files.items():
        if path not in known:
            out.append(("REVIEW", f"{path}: not in the published repository"))
        elif path in published and published[path] != digest:
            out.append(("BLOCK", f"{path}: does not match the published file"))

    for original in bases[:3]:
        try:
            base_info = api.model_info(original)
            base_card = base_info.card_data.to_dict() if base_info.card_data else {}
            out += license_findings(f"original model {original}", base_card)
            names, texts = {f.rfilename for f in base_info.siblings or []}, []
            with tempfile.TemporaryDirectory() as tmp:
                jinja = sorted((n for n in names if n.split("/")[-1] == "chat_template.jinja"), key=len)
                if jinja:  # some makers keep it in a subfolder
                    path = hf_hub_download(original, jinja[0], local_dir=tmp, token=False)
                    texts.append(Path(path).read_text(encoding="utf-8"))
                elif "tokenizer_config.json" in names:
                    path = hf_hub_download(original, "tokenizer_config.json", local_dir=tmp, token=False)
                    texts += [t for _, t in json_templates(Path(path)) if t]
            if templates and not texts:
                out.append(("REVIEW", f"could not find {original}'s chat template to compare"))
            elif any(t.strip() not in {x.strip() for x in texts} for _, t in templates):
                out.append(("REVIEW", f"chat template differs from the original model {original}"))
        except Exception as e:
            out.append(("REVIEW", f"original model {original} could not be checked ({type(e).__name__})"))
    return out, facts


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--repo", help="OWNER/MODEL on Hugging Face")
    parser.add_argument("--revision", help="full commit ID that was downloaded")
    parser.add_argument("--report", type=Path, help="save the results as JSON")
    args = parser.parse_args()
    if not args.folder.is_dir():
        parser.error(f"{args.folder} is not a folder")
    root = args.folder.resolve()
    files = sorted(p for p in root.rglob("*")
                   if p.is_file() and ".cache" not in p.relative_to(root).parts)
    findings, templates, hashes, facts = [], [], {}, {}

    if not any(p.suffix.lower() in WEIGHTS for p in files):
        findings.append(("REVIEW", "no model weights found in this folder"))

    print(f"Files in {root}:")
    for p in files:
        name, ext = str(p.relative_to(root)), p.suffix.lower()
        hashes[p.relative_to(root).as_posix()] = digest = sha256(p)
        print(f"  {digest}  {p.stat().st_size:>14,}  {name}")
        if p.is_symlink() and root not in p.resolve().parents:
            findings.append(("REVIEW", f"{name}: link to a file outside this folder"))
        findings += format_findings(p, name)
        if p.name.lower() in INSTALLERS:
            findings.append(("REVIEW", f"{name}: installs extra software. A model file should not need it"))
        if ext in {".md", ".json", ".yaml", ".yml", ".txt", ".py"} and p.stat().st_size < 50_000_000:
            if m := re.search(EXEC_FLAGS, p.read_text(encoding="utf-8", errors="replace"), re.I):
                findings.append(("REVIEW", f"{name}: tells you to run outside code or turn off a safety setting: {m.group(0)[:60]!r}"))
        if ext in EXECUTABLE:
            findings.append(("BLOCK", f"{name}: a program, which model weights never need"))
        elif ext in CODE:
            findings.append(("REVIEW", f"{name}: code. Read it, and never use trust_remote_code"))
        elif ext in PICKLE:
            findings.append(("REVIEW", f"{name}: pickle-style file that can run code on load. Prefer safetensors or GGUF"))
        try:
            if ext == ".gguf":
                found = list(gguf_templates(p))
            elif ext == ".json":
                found = list(json_templates(p))
            elif ext == ".jinja" or p.name.lower() in {"modelfile", "template", "system"}:
                found = [(p.name, p.read_text(encoding="utf-8", errors="replace"))]
            else:
                found = []
        except Exception as e:
            findings.append(("REVIEW", f"{name}: could not be read ({type(e).__name__})"))
            continue
        for key, text in found:
            if text is None:
                findings.append(("REVIEW", f"{name}: asks to run the repository's own code (auto_map)"))
            else:
                templates.append((f"{name} [{key}]", text))
                findings += template_findings(name, text)

    if len({text.strip() for _, text in templates}) > 1:
        findings.append(("REVIEW", "the folder holds chat templates that differ from each other"))

    if args.repo:
        try:
            found, facts = hub_findings(args.repo, args.revision, root, hashes, templates)
            findings += found
        except Exception as e:
            findings.append(("REVIEW", f"publisher, license and hash checks failed ({type(e).__name__}: {str(e)[:120]})"))
    else:
        findings.append(("REVIEW", "publisher, license and hash checks skipped. Add --repo and --revision"))

    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "report.json"
        env = {**os.environ, "PROMPTFOO_DISABLE_TELEMETRY": "1", "NO_ANALYTICS": "1"}
        run = subprocess.run(
            [str(Path(sys.executable).with_name("modelaudit")), "scan", str(root), "--strict",
             "--no-triage", "--quiet", "--format", "json", "--output", str(report)],
            env=env, cwd=tmp, capture_output=True, text=True)
        try:
            issues = json.loads(report.read_text()).get("issues", [])
        except (OSError, ValueError):
            issues = []
        for i in issues:
            level = {"critical": "BLOCK", "warning": "REVIEW"}.get(i.get("severity"))
            if "unexplained bytes" in str(i.get("message")):
                level = "BLOCK"  # how real trojans were hidden in GGUF files in Nov 2026
            if level:
                where = str(i.get("location") or "").replace(str(root) + os.sep, "")
                findings.append((level, f"ModelAudit, {where}: {i.get('message')}"))
        if run.returncode not in (0, 1):
            findings.append(("REVIEW", f"ModelAudit did not finish (exit {run.returncode}): {run.stderr.strip()[-300:]}"))

    print("\nChat templates (read these yourself, they steer every reply):")
    for source, text in templates:
        # repr-style escaping stops hidden control characters reaching the terminal
        print(f"--- {source}")
        for line in text.splitlines():
            print("  | " + line.encode("unicode_escape").decode())
    if not templates:
        print("  none found")

    if facts:
        print("\nPublisher and license:")
        for key, value in facts.items():
            print(f"  {key}: {value}")

    print("\nFindings:")
    for level, message in sorted(set(findings)):
        print(f"  {level:6} {message}")
    if not findings:
        print("  none")
    levels = {level for level, _ in findings}
    verdict = "BLOCK" if "BLOCK" in levels else "REVIEW" if "REVIEW" in levels else "PASS"
    print(f"\nVERDICT: {verdict}")
    if args.report:
        args.report.write_text(json.dumps({
            "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "verdict": verdict,
            "hub": facts, "sha256": hashes,
            "findings": [{"level": l, "message": m} for l, m in sorted(set(findings))]}, indent=2) + "\n")
    sys.exit({"PASS": 0, "REVIEW": 1, "BLOCK": 2}[verdict])


if __name__ == "__main__":
    main()
