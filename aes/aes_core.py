from aes.constants import S_BOX, INV_S_BOX
from aes.utils import bytes_to_matrix, matrix_to_bytes
from aes.keys import key_expansion


# ---------------------------
# OPÉRATIONS DE BASE
# ---------------------------

def add_round_key(state, round_key):
    for col in range(4):
        for row in range(4):
            state[col][row] ^= round_key[col][row]


def sub_bytes(state):
    for col in range(4):
        for row in range(4):
            state[col][row] = S_BOX[state[col][row]]


def inv_sub_bytes(state):
    #utilisée en déchiffrement
    for col in range(4):
        for row in range(4):
            state[col][row] = INV_S_BOX[state[col][row]]


def shift_rows(state):
    # Décalage des lignes vers la gauche
    for row in range(1, 4):
        values = [state[col][row] for col in range(4)]
        values = values[row:] + values[:row]
        for col in range(4):
            state[col][row] = values[col]


def inv_shift_rows(state):
    # Décalage inverse des lignes vers la droite
    for row in range(1, 4):
        values = [state[col][row] for col in range(4)]
        values = values[-row:] + values[:-row]
        for col in range(4):
            state[col][row] = values[col]


# ---------------------------
# MULTIPLICATION DANS GF(2^8)
# ---------------------------

def gmul(a, b):
    #Multiplie deux octets dans le corps fini GF(2^8)
    #utilisé par AES (avec le polynôme irréductible 0x11B).
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        high_bit = a & 0x80
        a <<= 1
        if high_bit:
            a ^= 0x1B  # réduction modulo le polynôme AES
        a &= 0xFF
        b >>= 1
    return p


def mix_columns(state):
    # Transformation linéaire appliquée sur chaque colonne
    # Permet de diffuser les bits (diffusion)
    for col in range(4):
        a = state[col]
        state[col] = [
            gmul(a[0], 2) ^ gmul(a[1], 3) ^ a[2] ^ a[3],
            a[0] ^ gmul(a[1], 2) ^ gmul(a[2], 3) ^ a[3],
            a[0] ^ a[1] ^ gmul(a[2], 2) ^ gmul(a[3], 3),
            gmul(a[0], 3) ^ a[1] ^ a[2] ^ gmul(a[3], 2),
        ]


def inv_mix_columns(state):
    # Transformation inverse de MixColumns
    for col in range(4):
        a = state[col]
        state[col] = [
            gmul(a[0], 14) ^ gmul(a[1], 11) ^ gmul(a[2], 13) ^ gmul(a[3], 9),
            gmul(a[0], 9) ^ gmul(a[1], 14) ^ gmul(a[2], 11) ^ gmul(a[3], 13),
            gmul(a[0], 13) ^ gmul(a[1], 9) ^ gmul(a[2], 14) ^ gmul(a[3], 11),
            gmul(a[0], 11) ^ gmul(a[1], 13) ^ gmul(a[2], 9) ^ gmul(a[3], 14),
        ]


# ---------------------------
# GESTION DES CLÉS DE TOUR
# ---------------------------

def get_round_keys(key):
    # Génère toutes les clés de tour à partir de la clé initiale
    words = key_expansion(key)

    Nb = 4  # nombre de colonnes
    Nr = len(words) // Nb - 1  # nombre de tours

    round_keys = []

    for i in range(Nr + 1):
        chunk = words[i * Nb:(i + 1) * Nb]
        round_keys.append(chunk)

    return round_keys


# ---------------------------
# CHIFFREMENT AES
# ---------------------------

def encrypt_block(block: bytes, key: bytes) -> bytes:
    # Convertit le bloc en matrice d'état (4x4)
    state = bytes_to_matrix(block)
    round_keys = get_round_keys(key)

    Nr = len(round_keys) - 1

    # Tour initial
    add_round_key(state, round_keys[0])

    # Tours principaux
    for i in range(1, Nr):
        sub_bytes(state)       # substitution
        shift_rows(state)      # permutation
        mix_columns(state)     # diffusion
        add_round_key(state, round_keys[i])  # ajout de clé

    # Dernier tour (sans mix_columns)
    sub_bytes(state)
    shift_rows(state)
    add_round_key(state, round_keys[Nr])

    return matrix_to_bytes(state)


# ---------------------------
# DÉCHIFFREMENT AES
# ---------------------------

def decrypt_block(block: bytes, key: bytes) -> bytes:
    # Conversion en matrice d'état
    state = bytes_to_matrix(block)
    round_keys = get_round_keys(key)

    Nr = len(round_keys) - 1

    # Tour initial avec dernière clé
    add_round_key(state, round_keys[Nr])

    # Tours principaux ordre inverse
    for i in range(Nr - 1, 0, -1):
        inv_shift_rows(state)
        inv_sub_bytes(state)
        add_round_key(state, round_keys[i])
        inv_mix_columns(state)

    # Dernier tour
    inv_shift_rows(state)
    inv_sub_bytes(state)
    add_round_key(state, round_keys[0])

    return matrix_to_bytes(state)