from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import os

BLOCK_SIZE = 16
ORACLE_KEY = os.urandom(16)

def encrypt(plaintext):
    iv = os.urandom(BLOCK_SIZE)
    cipher = AES.new(ORACLE_KEY, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(pad(plaintext.encode("utf-8"), BLOCK_SIZE))
    return ciphertext

def padding_oracle(iv, ciphertext):
    try:
        cipher = AES.new(ORACLE_KEY, AES.MODE_CBC, iv)
        plaintext = cipher.decrypt(ciphertext)
        unpad(plaintext, BLOCK_SIZE)
        return True
    except ValueError:
        return False

def attack_last_byte(ciphertext):
    blocks = [ciphertext[i:i + BLOCK_SIZE]
              for i in range(0, len(ciphertext), BLOCK_SIZE)]

    if len(blocks) >= 2:
        c1 = bytearray(blocks[-2])
        c2 = blocks[-1]

    found_intermediate = False
    for guess in range(256):
        modified_c1 = bytearray(c1)
        modified_c1[15] = guess

        if padding_oracle(bytes(modified_c1), c2):
            verify = bytearray(modified_c1)
            verify[14] ^= 0xFF
            if padding_oracle(bytes(verify), c2):
                found_intermediate = guess
                break

    intermediate_state = found_intermediate ^ 0x01
    plaintext_last_byte = intermediate_state ^ c1[15]

    return plaintext_last_byte

def attack_last_block(ciphertext):
    blocks = [ciphertext[i:i + BLOCK_SIZE]
              for i in range(0, len(ciphertext), BLOCK_SIZE)]

    c1 = bytearray(blocks[-2])
    c2 = blocks[-1]

    intermediate = [0] * BLOCK_SIZE
    plaintext = [0] * BLOCK_SIZE

    for byte_index in range(BLOCK_SIZE - 1, -1, -1):
        padding_value = BLOCK_SIZE - byte_index

        for guess in range(256):
            modified_c1 = bytearray(c1)

            for j in range(byte_index + 1, BLOCK_SIZE):
                modified_c1[j] = intermediate[j] ^ padding_value

            modified_c1[byte_index] = guess

            if padding_oracle(bytes(modified_c1), c2):
                intermediate[byte_index] = guess ^ padding_value
                plaintext[byte_index] = intermediate[byte_index] ^ c1[byte_index]
                break

    return bytes(plaintext)

def attack_full_plaintext(ciphertext):
    blocks = [ciphertext[i:i + BLOCK_SIZE]
              for i in range(0, len(ciphertext), BLOCK_SIZE)]

    recovered_plaintext = b""

    for block_index in range(1, len(blocks)):
        c1 = bytearray(blocks[block_index - 1])
        c2 = blocks[block_index]

        intermediate = [0] * BLOCK_SIZE
        plaintext_block = [0] * BLOCK_SIZE

        for byte_index in range(BLOCK_SIZE - 1, -1, -1):
            padding_value = BLOCK_SIZE - byte_index

            for guess in range(256):
                modified_c1 = bytearray(c1)

                for j in range(byte_index + 1, BLOCK_SIZE):
                    modified_c1[j] = intermediate[j] ^ padding_value

                modified_c1[byte_index] = guess

                if padding_oracle(bytes(modified_c1), c2):
                    intermediate[byte_index] = guess ^ padding_value
                    plaintext_block[byte_index] = intermediate[byte_index] ^ c1[byte_index]
                    break
        recovered_plaintext += bytes(plaintext_block)

    return recovered_plaintext

plaintext = input("\n Plaintext: ")
key = os.urandom(16)
ciphertext = encrypt(plaintext)

# ========================== Zadanie 1
# attacked_last_byte = attack_last_byte(ciphertext)

# padded = pad(plaintext.encode("utf-8"), BLOCK_SIZE)
# print("\nOryginał ostatni zaszyfrowany bajt", hex(padded[-1]))
# print("Obliczony ostatni bajt :", hex(attacked_last_byte))
# print("Zgadza się:", padded[-1] == attacked_last_byte)

# ========================== Zadanie 2
# attacked_last_block = attack_last_block(ciphertext)
# padded = pad(plaintext.encode(), BLOCK_SIZE)

# print("\nOryginał:", padded[-BLOCK_SIZE:].hex())
# print("Obliczony:", attacked_last_block.hex())
# print("Zgadza się:", attacked_last_block == padded[-BLOCK_SIZE:])

# ========================== Zadanie 3
attacked_full = attack_full_plaintext(ciphertext)
padded = pad(plaintext.encode(), BLOCK_SIZE)

for i in range(0, len(attacked_full), BLOCK_SIZE):
    block = attacked_full[i:i + BLOCK_SIZE]
    text_part = ''.join(chr(b) for b in block)

    print(f" TEXT: {text_part}")