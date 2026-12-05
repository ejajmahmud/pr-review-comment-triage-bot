"""Core PR review comment parser, deduplicator, and locality-aware prioritizer."""
from collections import defaultdict
from dataclasses import dataclass, field
import re
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple, Union


_SUGGESTION_RE = re.compile(r"```suggestion\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)
_DIFF_BLOCK_RE = re.compile(r"```diff\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)
_RULE_CODE_RE = re.compile(r"\b([A-Z]{1,4}\d{2,4}|CWE-\d+|CVE-\d{4}-\d+)\b")
_ACK_RE = re.compile(r"^(?:lgtm|looks good(?: to me)?|\+1|ship it|approved|thanks!?|nice!?)\s*[.!]*$", re.IGNORECASE)
_WORD_RE = re.compile(r"[a-z0-9_]+")

_SEVERITY_WEIGHT = {
    "BLOCKER": 100.0,
    "HIGH": 75.0,
    "MEDIUM": 45.0,
    "LOW": 20.0,
    "NIT": 8.0,
}

_SEVERITY_RANK = {"BLOCKER": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NIT": 0}


@dataclass
class ReviewComment:
    comment_id: str
    path: str
    line: int
    body: str
    author: str = "reviewer"
    is_bot: bool = False
    thread_id: Optional[str] = None
    end_line: Optional[int] = None
    resolved: bool = False
    created_at: str = ""


@dataclass
class TriagedItem:
    item_id: str
    primary_comment_id: str
    merged_comment_ids: List[str]
    path: str
    line_start: int
    line_end: int
    severity: str
    category: str
    patchable: bool
    suggested_patch: Optional[str]
    priority_score: float
    summary: str
    authors: List[str]
    rule_codes: List[str] = field(default_factory=list)


@dataclass
class FileWorkBatch:
    path: str
    max_severity: str
    total_priority: float
    items: List[TriagedItem] = field(default_factory=list)


@dataclass
class TriagePlan:
    total_input: int
    unresolved_count: int
    deduplicated_count: int
    batches: List[FileWorkBatch] = field(default_factory=list)
    ordered_items: List[TriagedItem] = field(default_factory=list)


def _tokenize(text: str) -> Set[str]:
    cleaned = _SUGGESTION_RE.sub(" ", text)
    cleaned = _DIFF_BLOCK_RE.sub(" ", cleaned)
    stop = {"the", "a", "an", "to", "in", "of", "for", "this", "is", "it", "be", "and", "or", "on", "please"}
    return {w for w in _WORD_RE.findall(cleaned.lower()) if w not in stop and len(w) > 1}


def _jaccard(a: Set[str], b: Set[str]) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _extract_patch(body: str) -> Tuple[bool, Optional[str]]:
    m = _SUGGESTION_RE.search(body)
    if m:
        return True, m.group(1).rstrip("\n")
    m2 = _DIFF_BLOCK_RE.search(body)
    if m2:
        return True, m2.group(1).rstrip("\n")
    lower = body.lower()
    if any(k in lower for k in ("replace with", "change to", "use `", "rename to", "remove unused")):
        return True, None
    return False, None


def _classify_severity_and_category(body: str, is_bot: bool) -> Tuple[str, str]:
    lower = body.lower()
    if any(k in lower for k in (
        "sql injection", "xss", "ssrf", "rce", "command injection", "hardcoded secret",
        "credential", "auth bypass", "data loss", "race condition", "deadlock", "null pointer",
        "crash", "security", "blocker", "must fix", "cwe-", "cve-",
    )):
        cat = "security" if any(k in lower for k in ("injection", "xss", "ssrf", "secret", "auth", "security", "cwe-", "cve-")) else "correctness"
        return "BLOCKER", cat
    if any(k in lower for k in (
        "bug", "exception", "unhandled", "memory leak", "resource leak", "broken",
        "incorrect", "wrong", "regression", "timeout", "fail",
    )):
        return "HIGH", "bug"
    if any(k in lower for k in ("nit:", "[nit]", "minor", "typo", "formatting", "whitespace", "style", "docstring")):
        return ("NIT" if is_bot or "nit" in lower or "typo" in lower else "LOW"), "style"
    if any(k in lower for k in ("test", "coverage", "edge case", "refactor", "complexity", "performance", "n+1")):
        return "MEDIUM", "maintainability"
    return ("LOW" if is_bot else "MEDIUM"), "general"


class ReviewTriageBot:
    """Deduplicates, scores, and batches PR review comments for autonomous fixing."""

    def __init__(self, line_proximity: int = 5, similarity_threshold: float = 0.45) -> None:
        self.line_proximity = line_proximity
        self.similarity_threshold = similarity_threshold

    @staticmethod
    def _coerce(raw: Union[ReviewComment, Dict[str, Any]]) -> ReviewComment:
        if isinstance(raw, ReviewComment):
            return raw
        return ReviewComment(
            comment_id=str(raw["comment_id"]),
            path=str(raw.get("path", "<pr>")).replace("\\", "/"),
            line=int(raw.get("line") or 0),
            body=str(raw.get("body", "")),
            author=str(raw.get("author", "reviewer")),
            is_bot=bool(raw.get("is_bot", False)),
            thread_id=raw.get("thread_id"),
            end_line=int(raw["end_line"]) if raw.get("end_line") is not None else None,
            resolved=bool(raw.get("resolved", False)),
            created_at=str(raw.get("created_at", "")),
        )

    def _is_duplicate(self, c: ReviewComment, cluster: List[ReviewComment]) -> bool:
        c_tokens = _tokenize(c.body)
        c_rules = set(_RULE_CODE_RE.findall(c.body))
        for existing in cluster:
            if existing.path != c.path:
                continue
            e_end = existing.end_line if existing.end_line is not None else existing.line
            c_end = c.end_line if c.end_line is not None else c.line
            if abs(c.line - existing.line) > self.line_proximity and abs(c_end - e_end) > self.line_proximity:
                continue
            e_rules = set(_RULE_CODE_RE.findall(existing.body))
            if c_rules and e_rules and (c_rules & e_rules):
                return True
            if _jaccard(c_tokens, _tokenize(existing.body)) >= self.similarity_threshold:
                return True
        return False

    def triage(
        self,
        comments: Iterable[Union[ReviewComment, Dict[str, Any]]],
        include_resolved: bool = False,
    ) -> TriagePlan:
        """Filters, deduplicates, prioritizes, and batches PR review threads by file."""
        all_comments = [self._coerce(c) for c in comments]
        active: List[ReviewComment] = []
        for c in all_comments:
            if not include_resolved and c.resolved:
                continue
            stripped = c.body.strip()
            if not stripped or _ACK_RE.match(stripped):
                continue
            active.append(c)

        by_file: Dict[str, List[ReviewComment]] = defaultdict(list)
        for c in active:
            by_file[c.path].append(c)

        items: List[TriagedItem] = []
        item_seq = 1
        for path in sorted(by_file):
            file_comments = sorted(by_file[path], key=lambda x: (x.line, x.is_bot, x.comment_id))
            clusters: List[List[ReviewComment]] = []
            for c in file_comments:
                placed = False
                for cl in clusters:
                    if self._is_duplicate(c, cl):
                        cl.append(c)
                        placed = True
                        break
                if not placed:
                    clusters.append([c])

            for cl in clusters:
                # Prefer human comment as primary if present, else highest severity
                best_sev = "NIT"
                best_cat = "general"
                patchable = False
                patch_code: Optional[str] = None
                all_rules: Set[str] = set()
                has_human = any(not x.is_bot for x in cl)

                for x in cl:
                    sev, cat = _classify_severity_and_category(x.body, x.is_bot)
                    if _SEVERITY_RANK[sev] > _SEVERITY_RANK[best_sev]:
                        best_sev = sev
                        best_cat = cat
                    p_ok, p_txt = _extract_patch(x.body)
                    if p_ok:
                        patchable = True
                        if p_txt and patch_code is None:
                            patch_code = p_txt
                    all_rules.update(_RULE_CODE_RE.findall(x.body))

                primary = sorted(cl, key=lambda x: (x.is_bot, x.line, x.comment_id))[0]
                line_start = min(x.line for x in cl)
                line_end = max((x.end_line if x.end_line is not None else x.line) for x in cl)
                human_bonus = 10.0 if has_human else 0.0
                patch_bonus = 12.0 if patchable else 0.0
                corroboration_bonus = min(15.0, 5.0 * (len(cl) - 1))
                priority = round(
                    _SEVERITY_WEIGHT[best_sev] + human_bonus + patch_bonus + corroboration_bonus,
                    2,
                )
                first_line = primary.body.strip().splitlines()[0][:120]
                items.append(
                    TriagedItem(
                        item_id=f"TRI-{item_seq:03d}",
                        primary_comment_id=primary.comment_id,
                        merged_comment_ids=[x.comment_id for x in cl],
                        path=path,
                        line_start=line_start,
                        line_end=line_end,
                        severity=best_sev,
                        category=best_cat,
                        patchable=patchable,
                        suggested_patch=patch_code,
                        priority_score=priority,
                        summary=first_line,
                        authors=sorted({x.author for x in cl}),
                        rule_codes=sorted(all_rules),
                    )
                )
                item_seq += 1

        batches_map: Dict[str, List[TriagedItem]] = defaultdict(list)
        for it in items:
            batches_map[it.path].append(it)

        batches: List[FileWorkBatch] = []
        for path, b_items in batches_map.items():
            b_items.sort(key=lambda x: (-x.priority_score, x.line_start))
            max_sev = max(b_items, key=lambda x: _SEVERITY_RANK[x.severity]).severity
            tot_prio = round(sum(x.priority_score for x in b_items), 2)
            batches.append(FileWorkBatch(path=path, max_severity=max_sev, total_priority=tot_prio, items=b_items))

        batches.sort(key=lambda b: (-_SEVERITY_RANK[b.max_severity], -b.total_priority, b.path))
        ordered_items = sorted(items, key=lambda x: (-x.priority_score, x.path, x.line_start))
        return TriagePlan(
            total_input=len(all_comments),
            unresolved_count=len(active),
            deduplicated_count=len(items),
            batches=batches,
            ordered_items=ordered_items,
        )
