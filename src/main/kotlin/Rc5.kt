package crypto.rc5

import java.security.AlgorithmParameters
import java.security.SecureRandom
import java.security.Security
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.RC5ParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.engines.RC532Engine
import org.bouncycastle.crypto.engines.RC564Engine
import org.bouncycastle.crypto.macs.CBCBlockCipherMac
import org.bouncycastle.crypto.modes.CBCBlockCipher
import org.bouncycastle.crypto.paddings.PKCS7Padding
import org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher
import org.bouncycastle.crypto.params.ParametersWithIV
import org.bouncycastle.crypto.params.RC5Parameters
import org.bouncycastle.jce.provider.BouncyCastleProvider

private const val RC5_VERSION = 0x10

private val plaintext = "sample plaintext".toByteArray()

private fun randomBytes(size: Int): ByteArray = ByteArray(size).also { SecureRandom().nextBytes(it) }

fun rc5WithJcaKeyGenerator(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyGenerator = KeyGenerator.getInstance("RC5", "BC")
    keyGenerator.init(128)
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("RC5/CBC/PKCS5Padding", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, key, RC5ParameterSpec(RC5_VERSION, 12, 32, randomBytes(8)))
    return cipher.doFinal(plaintext)
}

fun rc5WithJcaSecretKeySpec(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val key = SecretKeySpec(randomBytes(16), "RC5")
    val cipher = Cipher.getInstance("RC5/ECB/PKCS5Padding", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, key, RC5ParameterSpec(RC5_VERSION, 16, 32))
    return cipher.doFinal(plaintext)
}

fun rc5Word64WithJcaKeyGenerator(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyGenerator = KeyGenerator.getInstance("RC5-64", "BC")
    keyGenerator.init(256)
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("RC5-64/CBC/PKCS5Padding", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, key, RC5ParameterSpec(RC5_VERSION, 16, 64, randomBytes(16)))
    val parameters = AlgorithmParameters.getInstance("RC5-64", "BC")
    parameters.init(cipher.parameters.encoded)
    return cipher.doFinal(plaintext)
}

fun rc5Word32WithJcaAlias(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyGenerator = KeyGenerator.getInstance("RC5-32", "BC")
    keyGenerator.init(128)
    val key = keyGenerator.generateKey()
    val iv = randomBytes(8)
    val parameters = AlgorithmParameters.getInstance("RC5", "BC")
    parameters.init(IvParameterSpec(iv))
    val cipher = Cipher.getInstance("RC5-32/CBC/PKCS5Padding", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, key, RC5ParameterSpec(RC5_VERSION, 12, 32, iv))
    return cipher.doFinal(plaintext)
}

fun rc5MacWithJca(): Pair<ByteArray, ByteArray> {
    Security.addProvider(BouncyCastleProvider())
    val key = SecretKeySpec(randomBytes(16), "RC5")
    val mac = Mac.getInstance("RC5MAC", "BC")
    mac.init(key)
    val cfb8Mac = Mac.getInstance("RC5MAC/CFB8", "BC")
    cfb8Mac.init(key)
    return mac.doFinal(plaintext) to cfb8Mac.doFinal(plaintext)
}

fun rc5WithBouncyCastleLightweight(): ByteArray {
    val cipher = PaddedBufferedBlockCipher(CBCBlockCipher.newInstance(RC532Engine()), PKCS7Padding())
    cipher.init(true, ParametersWithIV(RC5Parameters(randomBytes(16), 12), randomBytes(8)))
    val output = ByteArray(cipher.getOutputSize(plaintext.size))
    var length = cipher.processBytes(plaintext, 0, plaintext.size, output, 0)
    length += cipher.doFinal(output, length)
    return output.copyOf(length)
}

fun rc5Word64WithBouncyCastleLightweight(): ByteArray {
    val cipher = PaddedBufferedBlockCipher(CBCBlockCipher.newInstance(RC564Engine()), PKCS7Padding())
    cipher.init(true, ParametersWithIV(RC5Parameters(randomBytes(32), 16), randomBytes(16)))
    val output = ByteArray(cipher.getOutputSize(plaintext.size))
    var length = cipher.processBytes(plaintext, 0, plaintext.size, output, 0)
    length += cipher.doFinal(output, length)
    return output.copyOf(length)
}

fun rc5CbcMacWithBouncyCastleLightweight(): ByteArray {
    val mac = CBCBlockCipherMac(RC532Engine())
    mac.init(RC5Parameters(randomBytes(16), 12))
    mac.update(plaintext, 0, plaintext.size)
    val output = ByteArray(mac.macSize)
    mac.doFinal(output, 0)
    return output
}
