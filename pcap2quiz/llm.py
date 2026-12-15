import json
import re
import sys
from pathlib import Path
import ollama

from pcap2quiz.i18n import _


def get_stage_quiz_json_schema() -> dict:
    """
    各解析フェーズ（統計 / Endpoints・Conversations / パケットチャンク）で共通使用する
    中間出力用 JSON Schema（summary + questions）を返す
    """
    return {
        "type": "object",
        "properties": {
            "summary": {"type": "string"},
            "questions": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "question": {"type": "string"},
                        "options": {
                            "type": "object",
                            "properties": {
                                "A": {"type": "string"},
                                "B": {"type": "string"},
                                "C": {"type": "string"},
                                "D": {"type": "string"},
                            },
                            "required": ["A", "B", "C", "D"],
                        },
                        "answer": {"type": "string", "enum": ["A", "B", "C", "D"]},
                        "explanation": {"type": "string"},
                    },
                    "required": ["question", "options", "answer", "explanation"],
                },
            },
        },
        "required": ["summary", "questions"],
    }


def get_selection_json_schema() -> dict:
    """
    問題数上限 (-n) 指定時の最終選抜ステップ用 JSON Schema を返す
    """
    return {
        "type": "object",
        "properties": {
            "selected_indices": {
                "type": "array",
                "items": {"type": "integer"},
            }
        },
        "required": ["selected_indices"],
    }


def _extract_summary_from_truncated_json(content: str) -> str:
    """Extract a complete JSON string value for 'summary' from truncated output if present."""
    m = re.search(r'"summary"\s*:\s*"', content)
    if not m:
        return ""
    quote_idx = m.end() - 1
    try:
        summary_val, _end = json.JSONDecoder().raw_decode(content, quote_idx)
        return summary_val.strip() if isinstance(summary_val, str) else ""
    except json.JSONDecodeError:
        return ""


def _strip_markdown_code_fence(content: str) -> str:
    """Strip surrounding markdown code fences if a model emits ```json ... ```."""
    stripped = content.strip()
    if stripped.startswith("```"):
        stripped = re.sub(r"^```[A-Za-z0-9_-]*\s*", "", stripped)
        stripped = re.sub(r"\s*```$", "", stripped)
    return stripped.strip()


def repair_truncated_quiz_json(content: str) -> dict | None:
    """
    LLMのコンテキスト上限等で末尾が途切れた不完全なJSON文字列から、
    完全に生成完了している問題オブジェクトまたは summary を救出・修復する
    """
    cleaned = _strip_markdown_code_fence(content)
    if not cleaned:
        return None

    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        pass

    last_brace = cleaned.rfind("}")
    while last_brace != -1:
        candidate = cleaned[: last_brace + 1].strip()
        for suffix in ("]}", "}", "}]}"):
            try:
                data = json.loads(candidate + suffix)
                if isinstance(data, dict) and isinstance(data.get("questions"), list):
                    return data
            except json.JSONDecodeError:
                pass
        last_brace = cleaned.rfind("}", 0, last_brace)

    summary_only = _extract_summary_from_truncated_json(cleaned)
    if summary_only:
        return {"summary": summary_only, "questions": []}

    return None


def load_and_format_prompt(template_path: str | Path, **kwargs) -> str:
    """
    外部プロンプトテンプレートを読み込み、変数を展開して返す
    """
    path = Path(template_path)
    if not path.exists():
        print(_("[!] Prompt template file not found: {path}").format(path=path))
        sys.exit(1)

    with open(path, "r", encoding="utf-8") as f:
        template_text = f.read()

    try:
        return template_text.format(**kwargs)
    except KeyError as e:
        print(
            _("[!] Prompt template formatting error (unknown placeholder key {key}): {path}").format(
                key=e, path=path
            )
        )
        sys.exit(1)


def call_ollama_json(
    prompt: str,
    schema: dict,
    model_name: str = "gemma:4",
    temperature: float = 0.25,
    num_predict: int = 4096,
    num_ctx: int = 16384,
    think: bool = False,
) -> dict:
    """
    Ollama API を呼び出して JSON Schema に準拠した辞書データを取得する
    """
    request_kwargs = {
        "model": model_name,
        "messages": [{"role": "user", "content": prompt}],
        "format": schema,
        "options": {
            "temperature": temperature,
            "num_predict": num_predict,
            "num_ctx": num_ctx,
        },
    }
    try:
        response = ollama.chat(**request_kwargs, think=think)
    except TypeError:
        response = ollama.chat(**request_kwargs)
    except Exception as e:
        if "think" in str(e).lower():
            response = ollama.chat(**request_kwargs)
        else:
            raise

    content = response["message"]["content"] or ""
    cleaned = _strip_markdown_code_fence(content)
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError as e:
        repaired = repair_truncated_quiz_json(cleaned)
        if repaired is not None:
            count = len(repaired.get("questions", []))
            if count > 0:
                print(_("[+] Recovered {count} question(s) from truncated JSON response.").format(count=count))
            else:
                print(_("[!] Warning: JSON response was truncated; recovered summary only."))
            return repaired
        done_reason = response.get("done_reason", "unknown")
        eval_count = response.get("eval_count", "?")
        print(
            _(
                "[!] Warning: Failed to parse Ollama response as JSON "
                "({error}, done_reason={done_reason}, eval_count={eval_count}). Skipping this step."
            ).format(error=e, done_reason=done_reason, eval_count=eval_count)
        )
        return {"summary": "", "questions": []}


def normalize_questions(raw_questions: list, source_label: str) -> list[dict]:
    """
    LLM 出力の問題配列を検証・正規化し、出題元メタデータ (source) を付与する
    """
    normalized = []
    if not isinstance(raw_questions, list):
        return normalized

    for q in raw_questions:
        if not isinstance(q, dict):
            continue
        question_text = str(q.get("question", "")).strip()
        options = q.get("options")
        answer = str(q.get("answer", "")).strip().upper()
        explanation = str(q.get("explanation", "")).strip()

        if not question_text or not isinstance(options, dict):
            continue
        if not all(k in options and str(options[k]).strip() for k in ("A", "B", "C", "D")):
            continue
        if answer not in ("A", "B", "C", "D"):
            continue

        normalized.append({
            "source": source_label,
            "question": question_text,
            "options": {k: str(options[k]).strip() for k in ("A", "B", "C", "D")},
            "answer": answer,
            "explanation": explanation,
        })

    return normalized
