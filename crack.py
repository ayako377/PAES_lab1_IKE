#!/usr/bin/env python3

import argparse
import hmac
import hashlib
import itertools
import string
import sys
import time


ALPHABETS = {
    "a": string.ascii_letters + string.digits,  # a-zA-Z0-9
    "d": string.digits,                        # 0-9
    "l": string.ascii_lowercase,               # a-z
    "u": string.ascii_uppercase,               # A-Z
}


def get_hash_func(hash_hex: str):
    length = len(hash_hex)
    if length == 32:
        return hashlib.md5, "md5"
    if length == 40:
        return hashlib.sha1, "sha1"
    raise ValueError(f"Неизвестная длина HASH: {length} (ожидается 32 для MD5 или 40 для SHA1)")


def parse_task(line: str):
    parts = line.strip().split("*")
    if len(parts) != 9:
        raise ValueError(f"Ожидалось 9 полей, получено {len(parts)}")
    return {
        "Ni": parts[0],
        "Nr": parts[1],
        "g_x": parts[2],
        "g_y": parts[3],
        "Ci": parts[4],
        "Cr": parts[5],
        "SAi": parts[6],
        "IDi": parts[7],
        "HASH": parts[8],
    }


def compute_hash_r(psk: bytes, data: dict, hash_func) -> bytes:
    Ni = bytes.fromhex(data["Ni"])
    Nr = bytes.fromhex(data["Nr"])
    g_x = bytes.fromhex(data["g_x"])
    g_y = bytes.fromhex(data["g_y"])
    Ci = bytes.fromhex(data["Ci"])
    Cr = bytes.fromhex(data["Cr"])
    SAi = bytes.fromhex(data["SAi"])
    IDi = bytes.fromhex(data["IDi"])

    # SKEYID = prf(PSK, Ni | Nr)
    skeyid = hmac.new(psk, Ni + Nr, hash_func).digest()

    # HASH_R = prf(SKEYID, g^xr | g^xi | CKY-R | CKY-I | SAi | IDir)
    payload = g_y + g_x + Cr + Ci + SAi + IDi
    return hmac.new(skeyid, payload, hash_func).digest()


def generate_candidates(mask: str):
    if not mask or any(c not in ALPHABETS for c in mask):
        raise ValueError(
            f"Некорректная маска '{mask}'. "
            "Допустимые символы: a (буквы+цифры), d (цифры), l (строчные), u (заглавные)"
        )
    charsets = [ALPHABETS[c] for c in mask]
    return itertools.product(*charsets), charsets


def main():
    parser = argparse.ArgumentParser(
        description="Восстановление PSK для IKEv1 Aggressive Mode"
    )
    parser.add_argument(
        "-m", "--mask",
        required=True,
        help="Маска пароля (например aaadd)"
    )
    parser.add_argument(
        "task_file",
        help="Файл с заданием (результат gen.py)"
    )
    parser.add_argument(
        "--progress",
        type=int,
        default=10000,
        help="Печатать статус каждые N попыток (по умолчанию 10000)"
    )
    args = parser.parse_args()

    try:
        with open(args.task_file, "r") as f:
            line = f.readline()
        data = parse_task(line)
    except Exception as e:
        print(f"Ошибка чтения файла задания: {e}", file=sys.stderr)
        sys.exit(1)

    try:
        hash_func, algo_name = get_hash_func(data["HASH"])
        target_hash = bytes.fromhex(data["HASH"])
    except Exception as e:
        print(f"Ошибка разбора HASH: {e}", file=sys.stderr)
        sys.exit(1)

    print(f"[*] Алгоритм: {algo_name.upper()}")
    print(f"[*] Длина пароля (по маске): {len(args.mask)}")
    print(f"[*] Маска: {args.mask}")
    print(f"[*] Целевой HASH: {data['HASH']}")
    print("[*] Начинаю перебор...\n")

    try:
        candidates, charsets = generate_candidates(args.mask)
    except ValueError as e:
        print(f"Ошибка маски: {e}", file=sys.stderr)
        sys.exit(1)

    total = 1
    for cs in charsets:
        total *= len(cs)

    start = time.time()
    checked = 0
    found = None

    for combo in candidates:
        password = "".join(combo)
        psk = password.encode("utf-8")

        try:
            computed = compute_hash_r(psk, data, hash_func)
        except Exception:
            checked += 1
            continue

        checked += 1

        if computed == target_hash:
            found = password
            break

        if checked % args.progress == 0:
            elapsed = time.time() - start
            rate = checked / elapsed if elapsed > 0 else 0
            pct = 100.0 * checked / total
            print(
                f"[+] Проверено: {checked}/{total} ({pct:.2f}%) | "
                f"скорость: {rate:.0f} pwd/s | текущий: {password}"
            )

    elapsed = time.time() - start

    print()
    if found is not None:
        print(f"[SUCCESS] Пароль найден: {found}")
        print(f"[*] Попыток: {checked}")
        print(f"[*] Время: {elapsed:.2f} с")
    else:
        print("[FAIL] Пароль не найден в заданном пространстве поиска")
        print(f"[*] Проверено: {checked}/{total}")
        print(f"[*] Время: {elapsed:.2f} с")


if __name__ == "__main__":
    main()
