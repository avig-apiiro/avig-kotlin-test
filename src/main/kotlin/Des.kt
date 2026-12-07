package crypto.des

import java.security.AlgorithmParameters
import java.security.SecureRandom
import java.security.Security
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.DESKeySpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.PBEParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.apache.commons.codec.digest.UnixCrypt
import org.bouncycastle.crypto.KeyGenerationParameters
import org.bouncycastle.crypto.engines.DESEngine
import org.bouncycastle.crypto.generators.DESKeyGenerator
import org.bouncycastle.crypto.macs.CBCBlockCipherMac
import org.bouncycastle.crypto.modes.CBCBlockCipher
import org.bouncycastle.crypto.paddings.PKCS7Padding
import org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher
import org.bouncycastle.crypto.params.DESParameters
import org.bouncycastle.crypto.params.ParametersWithIV
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.jasypt.encryption.pbe.StandardPBEStringEncryptor
import org.jasypt.util.text.BasicTextEncryptor

private val plaintext = "sample plaintext".toByteArray()

fun desWithJcaKeyGenerator(): ByteArray {
    val keyGenerator = KeyGenerator.getInstance("DES")
    keyGenerator.init(56)
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("DES/CBC/PKCS5Padding")
    cipher.init(Cipher.ENCRYPT_MODE, key)
    val parameters = AlgorithmParameters.getInstance("DES")
    parameters.init(IvParameterSpec(cipher.iv))
    return cipher.doFinal(plaintext)
}

fun desWithJcaSecretKeyFactory(): ByteArray {
    val rawKey = ByteArray(8).also { SecureRandom().nextBytes(it) }
    val keySpec = DESKeySpec(rawKey)
    val key = SecretKeyFactory.getInstance("DES").generateSecret(keySpec)
    val cipher = Cipher.getInstance("DES/ECB/PKCS5Padding")
    cipher.init(Cipher.ENCRYPT_MODE, key)
    return cipher.doFinal(plaintext)
}

fun desWithJcaSecretKeySpec(): ByteArray {
    val rawKey = ByteArray(8).also { SecureRandom().nextBytes(it) }
    val key = SecretKeySpec(rawKey, "DES")
    val cipher = Cipher.getInstance("DES")
    cipher.init(Cipher.ENCRYPT_MODE, key)
    return cipher.doFinal(plaintext)
}

fun desWithJcaPasswordBasedEncryption(): ByteArray {
    val salt = ByteArray(8).also { SecureRandom().nextBytes(it) }
    val keySpec = PBEKeySpec("sample-password".toCharArray())
    val key = SecretKeyFactory.getInstance("PBEWithMD5AndDES").generateSecret(keySpec)
    val cipher = Cipher.getInstance("PBEWithMD5AndDES")
    cipher.init(Cipher.ENCRYPT_MODE, key, PBEParameterSpec(salt, 1000))
    return cipher.doFinal(plaintext)
}

fun desWithBouncyCastleProvider(): Pair<ByteArray, ByteArray> {
    Security.addProvider(BouncyCastleProvider())
    val keyGenerator = KeyGenerator.getInstance("DES", "BC")
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("DES/CTR/NoPadding", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, key)
    val encrypted = cipher.doFinal(plaintext)
    val mac = Mac.getInstance("DESMAC", "BC")
    mac.init(key)
    return encrypted to mac.doFinal(plaintext)
}

fun desWithBouncyCastleLightweight(): ByteArray {
    val keyGenerator = DESKeyGenerator()
    keyGenerator.init(KeyGenerationParameters(SecureRandom(), 64))
    val key = keyGenerator.generateKey()
    val iv = ByteArray(8).also { SecureRandom().nextBytes(it) }
    val cipher = PaddedBufferedBlockCipher(CBCBlockCipher.newInstance(DESEngine()), PKCS7Padding())
    cipher.init(true, ParametersWithIV(DESParameters(key), iv))
    val output = ByteArray(cipher.getOutputSize(plaintext.size))
    var length = cipher.processBytes(plaintext, 0, plaintext.size, output, 0)
    length += cipher.doFinal(output, length)
    return output.copyOf(length)
}

fun desCbcMacWithBouncyCastleLightweight(): ByteArray {
    val key = ByteArray(8).also { SecureRandom().nextBytes(it) }
    DESParameters.setOddParity(key)
    val mac = CBCBlockCipherMac(DESEngine())
    mac.init(DESParameters(key))
    mac.update(plaintext, 0, plaintext.size)
    val output = ByteArray(mac.macSize)
    mac.doFinal(output, 0)
    return output
}

fun desWithJasyptStandardPbeEncryptor(): String {
    val encryptor = StandardPBEStringEncryptor()
    encryptor.setAlgorithm("PBEWithMD5AndDES")
    encryptor.setPassword("sample-password")
    return encryptor.encrypt("sample plaintext")
}

fun desWithJasyptBasicTextEncryptor(): String {
    val encryptor = BasicTextEncryptor()
    encryptor.setPassword("sample-password")
    return encryptor.encrypt("sample plaintext")
}

fun desWithApacheCommonsCodecUnixCrypt(): String {
    return UnixCrypt.crypt("sample-password", "ab")
}
