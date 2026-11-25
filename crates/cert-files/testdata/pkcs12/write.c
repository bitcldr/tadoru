/*
 * Writes the two PKCS #12 test files that the openssl command cannot write, through the library
 * of OpenSSL 3. make.sh builds and runs it.
 *
 * - bare-pbes1.p12: PBES1 (Triple DES) on the certificates and the key, and a MAC of SHA-1, all
 *   with a NULL password. Every KDF of PKCS #12 then takes no bytes of password: the bare form of
 *   the empty password.
 * - two-passwords.p12: the safes and the key under "secret", and the MAC under "other". Its first
 *   encrypted safe must fail its padding under "other", so that the reader refuses it as
 *   Undecrypted: a random salt gives a padding that holds about one time in 256, so the writer
 *   makes the file again until the padding fails.
 */
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <stdio.h>

/* 1 where the first encrypted safe of the file decrypts with a padding that holds under pass. */
static int padding_holds(PKCS12 *p12, const char *pass) {
    STACK_OF(PKCS7) *safes = PKCS12_unpack_authsafes(p12);
    int holds = 0;
    for (int i = 0; safes != NULL && i < sk_PKCS7_num(safes); i++) {
        PKCS7 *safe = sk_PKCS7_value(safes, i);
        if (PKCS7_type_is_encrypted(safe)) {
            PKCS7_ENC_CONTENT *content = safe->d.encrypted->enc_data;
            unsigned char *out = NULL;
            int length = 0;
            holds = PKCS12_pbe_crypt(content->algorithm, pass, -1, content->enc_data->data,
                                     content->enc_data->length, &out, &length, 0) != NULL;
            OPENSSL_clear_free(out, length);
            break;
        }
    }
    sk_PKCS7_pop_free(safes, PKCS7_free);
    return holds;
}

static int write_file(PKCS12 *p12, const char *path) {
    FILE *out = fopen(path, "wb");
    if (out == NULL || i2d_PKCS12_fp(out, p12) != 1) {
        return 0;
    }
    return fclose(out) == 0;
}

int main(void) {
    FILE *in = fopen("key.pem", "r");
    EVP_PKEY *key = in ? PEM_read_PrivateKey(in, NULL, NULL, NULL) : NULL;
    if (in) fclose(in);
    in = fopen("cert.pem", "r");
    X509 *cert = in ? PEM_read_X509(in, NULL, NULL, NULL) : NULL;
    if (in) fclose(in);
    if (key == NULL || cert == NULL) {
        fprintf(stderr, "write: cannot read key.pem or cert.pem\n");
        return 1;
    }
    int nid = NID_pbe_WithSHA1And3_Key_TripleDES_CBC;

    PKCS12 *bare = PKCS12_create(NULL, NULL, key, cert, NULL, nid, nid, 2048, 2048, 0);
    if (bare == NULL || !PKCS12_set_mac(bare, NULL, 0, NULL, 0, 2048, EVP_sha1())
        || !PKCS12_verify_mac(bare, NULL, 0) || PKCS12_verify_mac(bare, "", -1)
        || !write_file(bare, "bare-pbes1.p12")) {
        fprintf(stderr, "write: bare-pbes1.p12\n");
        ERR_print_errors_fp(stderr);
        return 1;
    }

    PKCS12 *two = NULL;
    for (int attempt = 0; attempt < 64; attempt++) {
        PKCS12_free(two);
        two = PKCS12_create("secret", NULL, key, cert, NULL, nid, nid, 2048, 2048, 0);
        if (two == NULL || (padding_holds(two, "secret") && !padding_holds(two, "other"))) {
            break;
        }
    }
    if (two == NULL || padding_holds(two, "other") || !padding_holds(two, "secret")
        || !PKCS12_set_mac(two, "other", -1, NULL, 0, 2048, EVP_sha256())
        || !PKCS12_verify_mac(two, "other", -1) || PKCS12_verify_mac(two, "secret", -1)
        || !write_file(two, "two-passwords.p12")) {
        fprintf(stderr, "write: two-passwords.p12\n");
        ERR_print_errors_fp(stderr);
        return 1;
    }
    return 0;
}
