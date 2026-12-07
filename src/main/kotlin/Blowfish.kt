package crypto.blowfish

import java.io.ByteArrayOutputStream
import java.security.AlgorithmParameters
import java.security.SecureRandom
import java.security.Security
import java.util.Date
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.apache.shiro.crypto.cipher.BlowfishCipherService
import org.apache.shiro.crypto.cipher.OperationMode
import org.apache.shiro.crypto.cipher.PaddingScheme
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.crypto.engines.BlowfishEngine
import org.bouncycastle.crypto.modes.CBCBlockCipher
import org.bouncycastle.crypto.paddings.PKCS7Padding
import org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.ParametersWithIV
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.openpgp.PGPEncryptedData
import org.bouncycastle.openpgp.PGPEncryptedDataGenerator
import org.bouncycastle.openpgp.PGPLiteralData
import org.bouncycastle.openpgp.PGPLiteralDataGenerator
import org.bouncycastle.openpgp.operator.bc.BcPBEKeyEncryptionMethodGenerator
import org.bouncycastle.openpgp.operator.bc.BcPGPDataEncryptorBuilder
import org.bouncycastle.openpgp.operator.jcajce.JcePBEKeyEncryptionMethodGenerator
import org.bouncycastle.openpgp.operator.jcajce.JcePGPDataEncryptorBuilder

private val plaintext = "blowfish sample payload".toByteArray()

fun blowfishWithJca(): ByteArray {
    val keyGenerator = KeyGenerator.getInstance("Blowfish")
    keyGenerator.init(128)
    val key = keyGenerator.generateKey()
    val iv = ByteArray(8).also { SecureRandom().nextBytes(it) }
    val cipher = Cipher.getInstance("Blowfish/CBC/PKCS5Padding")
    cipher.init(Cipher.ENCRYPT_MODE, key, IvParameterSpec(iv))
    return cipher.doFinal(plaintext)
}

fun blowfishWithJcaRawKeyAndAlgorithmParameters(): ByteArray {
    val rawKey = ByteArray(16).also { SecureRandom().nextBytes(it) }
    val key = SecretKeySpec(rawKey, "Blowfish")
    val encryptor = Cipher.getInstance("Blowfish/CFB/NoPadding")
    encryptor.init(Cipher.ENCRYPT_MODE, key)
    val ciphertext = encryptor.doFinal(plaintext)

    val parameters = AlgorithmParameters.getInstance("Blowfish")
    parameters.init(encryptor.parameters.encoded)
    val decryptor = Cipher.getInstance("Blowfish/CFB/NoPadding")
    decryptor.init(Cipher.DECRYPT_MODE, key, parameters)
    return decryptor.doFinal(ciphertext)
}

fun blowfishWithJcaBouncyCastleProvider(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyGenerator = KeyGenerator.getInstance("Blowfish", BouncyCastleProvider.PROVIDER_NAME)
    keyGenerator.init(256)
    val key = keyGenerator.generateKey()
    val iv = ByteArray(8).also { SecureRandom().nextBytes(it) }
    val cipher = Cipher.getInstance("Blowfish/CTR/NoPadding", BouncyCastleProvider.PROVIDER_NAME)
    cipher.init(Cipher.ENCRYPT_MODE, key, IvParameterSpec(iv))
    return cipher.doFinal(plaintext)
}

fun blowfishCmacWithBouncyCastleProvider(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val key = SecretKeySpec(ByteArray(16).also { SecureRandom().nextBytes(it) }, "Blowfish")
    val mac = Mac.getInstance("BlowfishCMAC", BouncyCastleProvider.PROVIDER_NAME)
    mac.init(key)
    return mac.doFinal(plaintext)
}

fun blowfishWithBouncyCastleLightweight(): ByteArray {
    val key = ByteArray(16).also { SecureRandom().nextBytes(it) }
    val iv = ByteArray(8).also { SecureRandom().nextBytes(it) }
    val cipher = PaddedBufferedBlockCipher(CBCBlockCipher.newInstance(BlowfishEngine()), PKCS7Padding())
    cipher.init(true, ParametersWithIV(KeyParameter(key), iv))
    val output = ByteArray(cipher.getOutputSize(plaintext.size))
    val written = cipher.processBytes(plaintext, 0, plaintext.size, output, 0)
    val total = written + cipher.doFinal(output, written)
    return output.copyOf(total)
}

fun blowfishWithBouncyCastleOpenPgpJca(passphrase: CharArray): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val encryptorBuilder = JcePGPDataEncryptorBuilder(SymmetricKeyAlgorithmTags.BLOWFISH)
        .setWithIntegrityPacket(true)
        .setSecureRandom(SecureRandom())
        .setProvider(BouncyCastleProvider.PROVIDER_NAME)
    val generator = PGPEncryptedDataGenerator(encryptorBuilder)
    generator.addMethod(JcePBEKeyEncryptionMethodGenerator(passphrase).setProvider(BouncyCastleProvider.PROVIDER_NAME))
    return writeLiteralData(generator)
}

fun blowfishWithBouncyCastleOpenPgpLightweight(passphrase: CharArray): ByteArray {
    val encryptorBuilder = BcPGPDataEncryptorBuilder(PGPEncryptedData.BLOWFISH)
        .setWithIntegrityPacket(true)
        .setSecureRandom(SecureRandom())
    val generator = PGPEncryptedDataGenerator(encryptorBuilder)
    generator.addMethod(BcPBEKeyEncryptionMethodGenerator(passphrase))
    return writeLiteralData(generator)
}

private fun writeLiteralData(generator: PGPEncryptedDataGenerator): ByteArray {
    val result = ByteArrayOutputStream()
    generator.open(result, ByteArray(4096)).use { encrypted ->
        PGPLiteralDataGenerator().open(encrypted, PGPLiteralData.BINARY, "payload", Date(), ByteArray(4096)).use { literal ->
            literal.write(plaintext)
        }
    }
    return result.toByteArray()
}

fun blowfishWithApacheShiro(): String {
    val cipherService = BlowfishCipherService()
    cipherService.keySize = 128
    cipherService.setMode(OperationMode.CBC)
    cipherService.setPaddingScheme(PaddingScheme.PKCS5)
    val key = cipherService.generateNewKey(128)
    return cipherService.encrypt(plaintext, key.encoded).toBase64()
}
