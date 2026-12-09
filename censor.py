import os
import re

WHITELIST = {
    "class", "grass", "pass", "glass", "bass",
    "cocktail", "peacock", "button", "title", "analysis",
    "как", "кто", "то", "на", "по", "за", "не", "ни", "да", "нет", "но", "он", "она"
}

LEET_MAP = str.maketrans({
    "@": "a", "4": "a",
    "3": "e", "€": "e",
    "1": "i", "!": "i", "|": "i",
    "0": "o",
    "$": "s", "5": "s",
    "7": "t", "+": "t",
})

BAD_WORDS = set()
BAD_STEMS = set()
BAD_PHRASES = []

def load_bad_words(folder: str = "uncensored"):
    if not os.path.isdir(folder):
        print(f"[!] Папка {folder} не найдена!")
        return
    for root, _, files in os.walk(folder):
        for fname in files:
            if fname.startswith(".") or fname.endswith((".md", ".yml", ".json")) or fname == "LICENSE":
                continue
            fpath = os.path.join(root, fname)
            with open(fpath, encoding="utf-8", errors="ignore") as f:
                for line in f:
                    w = line.strip().lower()
                    if len(w) <= 2 or w in WHITELIST:
                        continue
                    if " " in w:
                        BAD_PHRASES.append(w)
                    else:
                        BAD_WORDS.add(w)
                        if len(w) >= 5:
                            BAD_STEMS.add(w[:-1])
                            if len(w) >= 6:
                                BAD_STEMS.add(w[:-2])
    print(f"[✓] Загружено {len(BAD_WORDS)} слов, {len(BAD_STEMS)} основ и {len(BAD_PHRASES)} фраз")

def _normalize(word: str) -> str:
    w = word.lower().translate(LEET_MAP)
    return re.sub(r"(.)\1{2,}", r"\1", w)

RU_PREFIXES = ("хуй", "хуе", "хуё", "хуя", "хуи", "пизд", "бля", "еба", "ёба", "ебл", "ебн", "ёбн", "ебу", "муд", "гандон")

def _is_bad(w: str) -> bool:
    if w in WHITELIST:
        return False
    if w in BAD_WORDS:
        return True
    if w.startswith(RU_PREFIXES):
        return True
    if len(w) >= 5 and (w[:-1] in BAD_STEMS or w[:-2] in BAD_STEMS):
        return True
    return False

def censor_text(text: str) -> str:
    result = text
    lower_res = result.lower()
    for phrase in BAD_PHRASES:
        if phrase in lower_res:
            result = re.sub(re.escape(phrase), "[censure says yummy]", result, flags=re.IGNORECASE)
            lower_res = result.lower()

    tokens = re.findall(r"\w+|[^\w\s]+|\s+", result)
    out = []
    for token in tokens:
        low = token.lower()
        norm = _normalize(token)
        if _is_bad(low) or _is_bad(norm):
            out.append("*" * len(token))
        else:
            out.append(token)
    return "".join(out)

def has_profanity(text: str) -> bool:
    return censor_text(text) != text