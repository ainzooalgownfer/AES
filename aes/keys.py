
from aes.constants import S_BOX, RCON


def rot_word(word):
    #[a, b, c, d] -> [b, c, d, a]
    return word[1:] + word[:1]


def sub_word(word):
    return [S_BOX[b] for b in word]


def xor_words(a, b): 
    return [x ^ y for x, y in zip(a, b)]


def key_expansion(key: bytes):
    #Supports AES-128, AES-192, AES-256.
    key_length = len(key)

    if key_length == 16:
        Nk = 4
        Nr = 10
    elif key_length == 24:
        Nk = 6
        Nr = 12
    elif key_length == 32:
        Nk = 8
        Nr = 14
    else:
        raise ValueError("Key must be 16, 24, or 32 bytes long")

    Nb = 4  # toujours 4

    # convertit la clé en une liste de mots de 4 octets
    words = []
    for i in range(Nk):
        words.append(list(key[4 * i:4 * (i + 1)]))

    # génère les mots de la clé de tour
    for i in range(Nk, Nb * (Nr + 1)):
        temp = words[i - 1].copy()

        if i % Nk == 0:
            temp = xor_words(sub_word(rot_word(temp)), [RCON[i // Nk], 0, 0, 0])

        elif Nk > 6 and i % Nk == 4:
            temp = sub_word(temp)

        words.append(xor_words(words[i - Nk], temp))

    return words