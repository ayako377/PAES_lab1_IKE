#!/usr/bin/env python3

import argparse
import hmac
import hashlib
import sys


FIXED = {
    "Ci": "e7efb785d6d70a87aed6d592f3441a55",
    "Ni": "55eba8025a4de4cdd8dca07300bae6d75ba462eae63dc090dcaee66631f6e0ba",
    "g_x": "de40799e1a91ef9cbab071e3976dbbc67121f2b3df60675f6d20cc970be18c23f68c43631e9d77f255ce90b2ae57ad3f07110e3c47bb8c3e2d142134999cb41175cf9a8d176ef4351645e1f615b204c29c34d3a813fc4fa94498f33f664027ac1e7d96cadca141ad6e8968d83b86918ddbe66ec9329480e476c751e974e8f36f",
    "Cr": "86f68e149cd35091f1dc098d3ad9abfe",
    "Nr": "98ee50b00f35e1346dda8e8ae742a9f4b3dc1e5ec242237884c35a7574466168",
    "g_y": "0f96edb340645cc37ccd603632271cc393bcd1a749efa40daa0a2ca4afe98293a3a06658234bafdb91e2a525f62ceb44c8c9ab415ad9be334ac6978cb9457b7a0da2ee75634541c43255bcbe3bae6d25401a7d430209f8736574611169305fe27ae1f78884f88564202159c521a59042a8272d63823d2f323a18e8f625a857ec",
    "SAi": "940f147229b7c3c7e21ae7ed9501d64f",
    "IDi": "2693642aaa74e173d46de3f3965ee1d3"
}


def get_prf(algo: str):
    algo = algo.lower()
    if algo == "md5":
        return hashlib.md5
    if algo in ("sha1", "sha"):
        return hashlib.sha1
    raise ValueError(f"Неподдерживаемый алгоритм: {algo}. Используйте md5 или sha1")


def compute_hash_r(psk: bytes, algo: str) -> str:

    hash_func = get_prf(algo)

    Ni = bytes.fromhex(FIXED["Ni"])
    Nr = bytes.fromhex(FIXED["Nr"])
    g_x = bytes.fromhex(FIXED["g_x"])  # g^xi
    g_y = bytes.fromhex(FIXED["g_y"])  # g^xr
    Ci = bytes.fromhex(FIXED["Ci"])    # CKY-I
    Cr = bytes.fromhex(FIXED["Cr"])    # CKY-R
    SAi = bytes.fromhex(FIXED["SAi"])
    IDi = bytes.fromhex(FIXED["IDi"])  # IDir_b

    # SKEYID = prf(pre-shared-key, Ni_b | Nr_b)
    skeyid = hmac.new(psk, Ni + Nr, hash_func).digest()

    # HASH_R = prf(SKEYID, g^xr | g^xi | CKY-R | CKY-I | SAi_b | IDir_b)
    data = g_y + g_x + Cr + Ci + SAi + IDi
    hash_r = hmac.new(skeyid, data, hash_func).digest()

    return hash_r.hex()


def main():
    parser = argparse.ArgumentParser(
        description="Генерация тестового задания IKEv1 Aggressive Mode (PSK)"
    )
    parser.add_argument(
        "-m", "--method",
        required=True,
        choices=["md5", "sha1", "sha"],
        help="Алгоритм хеширования (md5 или sha1)"
    )
    parser.add_argument(
        "-p", "--password",
        required=True,
        help="Пароль (Pre-Shared Key)"
    )
    parser.add_argument(
        "-o", "--output",
        default=None,
        help="Файл для записи результата (по умолчанию — stdout)"
    )
    args = parser.parse_args()

    algo = "sha1" if args.method == "sha" else args.method
    psk = args.password.encode("utf-8")

    try:
        hash_r = compute_hash_r(psk, algo)
    except Exception as e:
        print(f"Ошибка вычисления: {e}", file=sys.stderr)
        sys.exit(1)

    line = "*".join([
        FIXED["Ni"],
        FIXED["Nr"],
        FIXED["g_x"],
        FIXED["g_y"],
        FIXED["Ci"],
        FIXED["Cr"],
        FIXED["SAi"],
        FIXED["IDi"],
        hash_r,
    ])

    if args.output:
        with open(args.output, "w") as f:
            f.write(line + "\n")
        print(f"Задание записано в {args.output}")
    else:
        print(line)


if __name__ == "__main__":
    main()
