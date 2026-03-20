package br.com.seguranca;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

public final class CriptografiaRobusta {
    private static final byte[] MAGIC = new byte[]{'C', 'R', 'P', '1'};
    private static final byte VERSION = 1;

    private static final int PBKDF2_ITERATIONS = 600_000;
    private static final int SALT_LENGTH = 16;
    private static final int IV_LENGTH = 12;
    private static final int KEY_LENGTH_BITS = 256;
    private static final int GCM_TAG_LENGTH_BITS = 128;

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private CriptografiaRobusta() {
    }

    public static String criptografarParaBase64(String textoPlano, char[] senha) throws GeneralSecurityException {
        byte[] plain = textoPlano.getBytes(StandardCharsets.UTF_8);
        byte[] encrypted = criptografar(plain, senha, null);
        Arrays.fill(plain, (byte) 0);
        return Base64.getEncoder().encodeToString(encrypted);
    }

    public static String descriptografarDeBase64(String payloadBase64, char[] senha) throws GeneralSecurityException {
        byte[] payload = Base64.getDecoder().decode(payloadBase64);
        byte[] decrypted = descriptografar(payload, senha, null);
        try {
            return new String(decrypted, StandardCharsets.UTF_8);
        } finally {
            Arrays.fill(decrypted, (byte) 0);
            Arrays.fill(payload, (byte) 0);
        }
    }

    public static byte[] criptografar(byte[] plaintext, char[] senha, byte[] aad) throws GeneralSecurityException {
        byte[] salt = new byte[SALT_LENGTH];
        byte[] iv = new byte[IV_LENGTH];
        SECURE_RANDOM.nextBytes(salt);
        SECURE_RANDOM.nextBytes(iv);

        SecretKey key = derivarChave(senha, salt, PBKDF2_ITERATIONS);
        byte[] cipherText;

        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv);
            cipher.init(Cipher.ENCRYPT_MODE, key, gcmSpec);
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }
            cipherText = cipher.doFinal(plaintext);
        } finally {
            limparChave(key);
        }

        ByteBuffer out = ByteBuffer.allocate(
                MAGIC.length + 1 + Integer.BYTES + 1 + 1 + SALT_LENGTH + IV_LENGTH + cipherText.length
        );
        out.put(MAGIC);
        out.put(VERSION);
        out.putInt(PBKDF2_ITERATIONS);
        out.put((byte) SALT_LENGTH);
        out.put((byte) IV_LENGTH);
        out.put(salt);
        out.put(iv);
        out.put(cipherText);

        Arrays.fill(salt, (byte) 0);
        Arrays.fill(iv, (byte) 0);

        return out.array();
    }

    public static byte[] descriptografar(byte[] payload, char[] senha, byte[] aad) throws GeneralSecurityException {
        ByteBuffer in = ByteBuffer.wrap(payload);

        byte[] magicIn = new byte[MAGIC.length];
        in.get(magicIn);
        if (!Arrays.equals(magicIn, MAGIC)) {
            throw new GeneralSecurityException("Payload invalido: cabecalho nao reconhecido.");
        }

        byte version = in.get();
        if (version != VERSION) {
            throw new GeneralSecurityException("Versao de payload nao suportada: " + version);
        }

        int iterations = in.getInt();
        int saltLen = Byte.toUnsignedInt(in.get());
        int ivLen = Byte.toUnsignedInt(in.get());

        if (saltLen < 16 || ivLen != IV_LENGTH || iterations < 200_000) {
            throw new GeneralSecurityException("Parametros de seguranca invalidos.");
        }

        byte[] salt = new byte[saltLen];
        byte[] iv = new byte[ivLen];
        in.get(salt);
        in.get(iv);

        byte[] cipherText = new byte[in.remaining()];
        in.get(cipherText);

        SecretKey key = derivarChave(senha, salt, iterations);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv);
            cipher.init(Cipher.DECRYPT_MODE, key, gcmSpec);
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }
            return cipher.doFinal(cipherText);
        } catch (AEADBadTagException e) {
            throw new GeneralSecurityException("Falha de autenticacao: senha incorreta ou dados adulterados.", e);
        } finally {
            limparChave(key);
            Arrays.fill(salt, (byte) 0);
            Arrays.fill(iv, (byte) 0);
            Arrays.fill(cipherText, (byte) 0);
        }
    }

    private static SecretKey derivarChave(char[] senha, byte[] salt, int iterations) throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(senha, salt, iterations, KEY_LENGTH_BITS);
        try {
            SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            byte[] keyBytes = skf.generateSecret(spec).getEncoded();
            try {
                return new SecretKeySpec(keyBytes, "AES");
            } finally {
                Arrays.fill(keyBytes, (byte) 0);
            }
        } finally {
            spec.clearPassword();
        }
    }

    private static void limparChave(SecretKey key) {
        byte[] encoded = key.getEncoded();
        if (encoded != null) {
            Arrays.fill(encoded, (byte) 0);
        }
    }

    public static void main(String[] args) throws Exception {
        char[] senha = "TroquePorUmaSenhaLongaEUnica".toCharArray();
        String mensagem = "Exemplo de segredo extremamente sensivel";

        String criptografado = criptografarParaBase64(mensagem, senha);
        String decriptografado = descriptografarDeBase64(criptografado, senha);

        System.out.println("Criptografado (Base64): " + criptografado);
        System.out.println("Decriptografado: " + decriptografado);

        Arrays.fill(senha, '\0');
    }
}
