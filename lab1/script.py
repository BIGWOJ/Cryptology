from Crypto.Hash import RIPEMD160
from Crypto.Util.Padding import pad
import binascii, time


def encode_in_hex_with_padding(plaintext: str):
    # Zamieniamy tekst na bajty
    byte_data = plaintext.encode('utf-8')
    # Dodajemy padding PKCS7
    padded_data = pad(byte_data, 16) # 16 bajtów to blok AES
    # Kodujemy na hex
    hex_data = binascii.hexlify(padded_data).decode('utf-8')
    # Formatowanie: każda linia 16 bajtów
    formatted_hex = [hex_data[i:i + 32] for i in range(0,
    len(hex_data), 32)]
    # Wyświetlamy wynik
    for line in formatted_hex:
        print(line)


from Crypto.Hash import SHA256, SHA3_256, MD5
import json

def compute_hashes(plaintext: str):
    # Przekształcamy tekst na bajty
    byte_data = plaintext.encode('utf-8')
    #Obliczamy skrót SHA-256
    sha256_hash = SHA256.new(byte_data).hexdigest()
    # Obliczamy skrót SHA3-256
    sha3_256_hash = SHA3_256.new(byte_data).hexdigest()
    # Obliczamy skrót MD5
    md5_hash = MD5.new(byte_data).hexdigest()
    #Zapisujemy skróty do jednego json
    package = {
    "message": plaintext,
    "hash1": sha256_hash,
    "hash2": md5_hash,
    "hash3": sha3_256_hash
    }
    #Konwersja json do tablicy bajtów
    package_json = json.dumps(package).encode("utf-8")

    ripemd160 = RIPEMD160.new()
    ripemd160.update(package_json)
    ripemd160_hash = ripemd160.hexdigest()

    # print(ripemd160_hash)



    # Wyświetlamy wyniki
    # print("\nSkróty:")
    # print(f"SHA-256: {sha256_hash}")
    # print(f"SHA3-256: {sha3_256_hash}")
    # print(f"MD5: {md5_hash}")





from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

def get_iv_ciphertext(password: str):
    password_bytes = password.encode('utf-8')
    hash_object = SHA256.new(password_bytes)
    digest = hash_object.digest()

    key = digest[:16]
    iv = digest[16:32]

    return key, iv


# 1. Bezpieczne generowanie klucza
def generate_secure_key():
    return get_random_bytes(32)

# 2. Funkcja szyfrująca
def encrypt_aes(plaintext: str, password: str) -> str:
    key, iv = get_iv_ciphertext(password)
    cipher = AES.new(key, AES.MODE_CBC, iv=iv)
    ciphertext = cipher.encrypt(pad(plaintext.encode('utf-8'),
    AES.block_size))
    return ciphertext.hex()

# 3. Funkcja deszyfrująca
def decrypt_aes(hex_ciphertext: str, password: str) -> str:
    key, iv = get_iv_ciphertext(password)
    ciphertext = bytes.fromhex(hex_ciphertext)

    cipher = AES.new(key, AES.MODE_CBC, iv=iv)
    plaintext = unpad(cipher.decrypt(ciphertext), AES.block_size)

    return plaintext.decode('utf-8')


def show_padding(plaintext: str):
    # tekst -> bajty
    byte_data = plaintext.encode('utf-8')

    # dodanie paddingu
    padded_data = pad(byte_data, 16)

    # kodowanie do hex
    hex_data = binascii.hexlify(padded_data).decode('utf-8')

    # wyświetlenie
    print("Tekst po paddingu (hex):")
    print(hex_data)

from Crypto.PublicKey import RSA
from Crypto.Signature import pss
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Random import get_random_bytes


#Demo szyforwania asymetrycznego
def zad3_szyfr_asym():
    # Generowanie klucza RSA
    key = RSA.generate(2048)
    # Eksport klucza publicznego i prywatnego
    private_key = key.export_key()
    public_key = key.publickey().export_key()
    print("Klucz publiczny:")
    print(public_key.decode())
    print("\nKlucz prywatny:")
    print(private_key.decode())
    # Tworzenie obiektu szyfrującego z klucza publicznego
    public_key_obj = RSA.import_key(public_key)
    cipher_rsa_encrypt = PKCS1_OAEP.new(public_key_obj)
    # Wiadomość do zaszyfrowania
    # message = "tajny tekst".encode("utf-8")
    message = "A"*214 
    # message = "A"*215
    message = message.encode("utf-8")
    # Szyfrowanie
    encrypted_message = cipher_rsa_encrypt.encrypt(message)
    print("\nZaszyfrowana wiadomość (hex):")
    print(encrypted_message.hex())

    # Tworzenie obiektu deszyfrującego z klucza prywatnego
    private_key_obj = RSA.import_key(private_key)
    cipher_rsa_decrypt = PKCS1_OAEP.new(private_key_obj)
    # Deszyfrowanie
    decrypted_message = cipher_rsa_decrypt.decrypt(encrypted_message)
    print("\nOdszyfrowana wiadomość:")
    print(decrypted_message.decode())


def zad1():
    encode_in_hex_with_padding("tajny tekst")
    compute_hashes("tajny tekst")

    start = time.perf_counter()
    for i in range(1000000):
        compute_hashes("tajny tekst")
    end = time.perf_counter()
    print(f"Czas: {end - start:.6f} s")

def zad2():
    # key = generate_secure_key()
    # plaintext = "tajny tekst"
    # # Szyfrowanie
    # ciphertext = encrypt_aes(plaintext, key)
    # print(f"Zaszyfrowane: {ciphertext}")
    # # Deszyfrowanie
    # decrypted = decrypt_aes(ciphertext, key)
    # print(f"Odszyfrowane: {decrypted}")
    #
    # show_padding(ciphertext)

    password = "haslo"
    plaintext = "tajny tekst"

    ciphertext = encrypt_aes(plaintext, password)
    print("Szyfrogram:", ciphertext)

    decrypted = decrypt_aes(ciphertext, password)
    print("Odszyfrowany tekst:", decrypted)

def zad3_podpis():
    # 1. Generowanie klucza RSA
    key = RSA.generate(2048)
    # 2. Eksport kluczy (opcjonalnie - można zapisać do pliku)
    private_key = key.export_key()
    public_key = key.publickey().export_key()
    print("Klucz publiczny:")
    print(public_key.decode())
    # 3. Wiadomość do podpisania
    message = "tajny tekst".encode("utf-8")
    # 4. Tworzenie skrótu wiadomości
    h = SHA256.new(message)
    # 5. Podpisywanie wiadomości kluczem prywatnym przy użyciu RSA PSS
    signer = pss.new(key)
    signature = signer.sign(h)
    print("\nPodpis (hex):")
    print(signature.hex())
    # 6. Weryfikacja podpisu kluczem publicznym
    public_key_obj = RSA.import_key(public_key)
    verifier = pss.new(public_key_obj)
    h = SHA256.new(message)
    try:
        verifier.verify(h, signature)
        print("\nPodpis jest poprawny!")
    except (ValueError, TypeError):
        print("\nPodpis nie jest poprawny!")

def zad4():
    # I.
    alice_key = RSA.generate(2048)
    bob_key = RSA.generate(2048)
    alice_public_key = alice_key.publickey()
    bob_public_key = bob_key.publickey()

    message = "Tekst od Alicji dla Boba"

    # II.
    h = SHA256.new(message.encode("utf-8"))
    signer = pss.new(alice_key)
    signature = signer.sign(h)
    print(f"\nPodpis (hex): {signature.hex()}")

    # III.
    random_password = generate_secure_key().hex()
    message_with_signature = message + signature.hex()
    ciphertext = encrypt_aes(message_with_signature, random_password)
    print(f"Zaszyfrowano wiadomość + podpis (hex): {ciphertext[:80]}...")

    # IV.
    cipher_rsa = PKCS1_OAEP.new(bob_public_key)
    encrypted_password = cipher_rsa.encrypt(random_password.encode("utf-8"))
    print(f"Zaszyfrowano hasło kluczem publicznym Boba (hex): {encrypted_password.hex()[:80]}...")

    # V.
    cipher_rsa_decrypt = PKCS1_OAEP.new(bob_key)
    decrypted_password = cipher_rsa_decrypt.decrypt(encrypted_password).decode("utf-8")
    print(f"Bob odszyfrował. Zgodność haseł: {decrypted_password == random_password}")

    # VI.
    decrypted = decrypt_aes(ciphertext, decrypted_password)
    decrypted_message = decrypted[:-512]
    decrypted_signature = bytes.fromhex(decrypted[-512:])
    print(f"Odszyfrowana wiadomość: {decrypted_message}")

    # VII.
    verifier = pss.new(alice_public_key)
    h = SHA256.new(decrypted_message.encode("utf-8"))
    try:
        verifier.verify(h, decrypted_signature)
        print("\nPodpis jest poprawny!")
    except (ValueError, TypeError):
        print("\nPodpis nie jest poprawny!")
    









# zad1()
# zad2()
# zad3_podpis()
# zad3_szyfr_asym()
zad4()



# Czy za pomocą przedstawionego szyfrowania asymetrycznego można zaszyfrować wiadomość o dowolnej długości? Poeksperymentuj z ciągami tekstowymi o różnej długości.
# Głównie zależy od wielkości bitów podanych jako wielkość klucza, czyli wartości w funkcji RSA.generate(2048) minus narzut paddingu. Dla 2048 bitów maks to 214 bajtów
# Szyfrowanie hybrydowe - RSA wyłącznie do przekazania klucza symetrycznego, nie do całej wiadomości


