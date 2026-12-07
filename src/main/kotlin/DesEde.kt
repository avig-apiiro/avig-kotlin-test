package crypto.desede

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.ByteArrayOutputStream
import java.io.StringWriter
import java.security.AlgorithmParameters
import java.security.KeyPair
import java.security.SecureRandom
import java.security.Security
import java.security.cert.X509Certificate
import java.util.Date
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.DESedeKeySpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.PBEParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.apache.shiro.crypto.cipher.DefaultBlockCipherService
import org.apache.shiro.crypto.cipher.OperationMode
import org.apache.shiro.crypto.cipher.PaddingScheme
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.cms.CMSAlgorithm
import org.bouncycastle.cms.CMSEnvelopedDataGenerator
import org.bouncycastle.cms.CMSProcessableByteArray
import org.bouncycastle.cms.jcajce.JceCMSContentEncryptorBuilder
import org.bouncycastle.cms.jcajce.JceKeyTransRecipientInfoGenerator
import org.bouncycastle.crypto.KeyGenerationParameters
import org.bouncycastle.crypto.engines.DESedeEngine
import org.bouncycastle.crypto.engines.DESedeWrapEngine
import org.bouncycastle.crypto.generators.DESedeKeyGenerator
import org.bouncycastle.crypto.macs.CMac
import org.bouncycastle.crypto.modes.CBCBlockCipher
import org.bouncycastle.crypto.paddings.PKCS7Padding
import org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher
import org.bouncycastle.crypto.params.DESedeParameters
import org.bouncycastle.crypto.params.ParametersWithIV
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.openpgp.PGPEncryptedDataGenerator
import org.bouncycastle.openpgp.PGPLiteralData
import org.bouncycastle.openpgp.PGPLiteralDataGenerator
import org.bouncycastle.openpgp.operator.bc.BcPBEKeyEncryptionMethodGenerator
import org.bouncycastle.openpgp.operator.bc.BcPGPDataEncryptorBuilder
import org.bouncycastle.openpgp.operator.jcajce.JcePBEKeyEncryptionMethodGenerator
import org.bouncycastle.openpgp.operator.jcajce.JcePGPDataEncryptorBuilder
import org.bouncycastle.openssl.PKCS8Generator
import org.bouncycastle.openssl.jcajce.JcaPEMWriter
import org.bouncycastle.openssl.jcajce.JcaPKCS8Generator
import org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8EncryptorBuilder
import org.bouncycastle.openssl.jcajce.JcePEMEncryptorBuilder
import org.jasypt.encryption.pbe.StandardPBEStringEncryptor
import org.jasypt.util.text.StrongTextEncryptor

private val plaintext = "sample plaintext".toByteArray()

private fun randomBytes(size: Int): ByteArray = ByteArray(size).also { SecureRandom().nextBytes(it) }

fun desedeWithJcaKeyGenerator(): ByteArray {
    val keyGenerator = KeyGenerator.getInstance("DESede")
    keyGenerator.init(168)
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("DESede/CBC/PKCS5Padding")
    cipher.init(Cipher.ENCRYPT_MODE, key)
    val parameters = AlgorithmParameters.getInstance("DESede")
    parameters.init(IvParameterSpec(cipher.iv))
    return cipher.doFinal(plaintext)
}

fun desedeWithJcaSecretKeyFactory(): ByteArray {
    val keySpec = DESedeKeySpec(randomBytes(DESedeKeySpec.DES_EDE_KEY_LEN))
    val key = SecretKeyFactory.getInstance("DESede").generateSecret(keySpec)
    val cipher = Cipher.getInstance("DESede/ECB/PKCS5Padding")
    cipher.init(Cipher.ENCRYPT_MODE, key)
    return cipher.doFinal(plaintext)
}

fun desedeWithJcaTripleDesAlias(): ByteArray {
    val key = SecretKeySpec(randomBytes(24), "TripleDES")
    val cipher = Cipher.getInstance("TripleDES/CBC/PKCS5Padding")
    cipher.init(Cipher.ENCRYPT_MODE, key, IvParameterSpec(randomBytes(8)))
    return cipher.doFinal(plaintext)
}

fun desedeWithJcaPasswordBasedEncryption(): ByteArray {
    val keySpec = PBEKeySpec("sample-password".toCharArray())
    val key = SecretKeyFactory.getInstance("PBEWithSHA1AndDESede").generateSecret(keySpec)
    val cipher = Cipher.getInstance("PBEWithSHA1AndDESede")
    cipher.init(Cipher.ENCRYPT_MODE, key, PBEParameterSpec(randomBytes(8), 10000))
    return cipher.doFinal(plaintext)
}

fun desedeKeyWrapWithJca(keyToWrap: SecretKeySpec): ByteArray {
    val keyGenerator = KeyGenerator.getInstance("DESede")
    keyGenerator.init(168)
    val keyEncryptionKey = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("DESedeWrap")
    cipher.init(Cipher.WRAP_MODE, keyEncryptionKey)
    return cipher.wrap(keyToWrap)
}

fun desedeWithBouncyCastleProvider(): Pair<ByteArray, ByteArray> {
    Security.addProvider(BouncyCastleProvider())
    val keyGenerator = KeyGenerator.getInstance("DESede", BouncyCastleProvider.PROVIDER_NAME)
    keyGenerator.init(192)
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("DESede/CBC/PKCS7Padding", BouncyCastleProvider.PROVIDER_NAME)
    cipher.init(Cipher.ENCRYPT_MODE, key)
    val encrypted = cipher.doFinal(plaintext)
    val mac = Mac.getInstance("DESedeCMAC", BouncyCastleProvider.PROVIDER_NAME)
    mac.init(key)
    return encrypted to mac.doFinal(plaintext)
}

fun desedePasswordBasedEncryptionWithBouncyCastleProvider(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keySpec = PBEKeySpec("sample-password".toCharArray(), randomBytes(16), 10000)
    val keyFactory = SecretKeyFactory.getInstance("PBEWithSHAAnd3-KeyTripleDES-CBC", BouncyCastleProvider.PROVIDER_NAME)
    val key = keyFactory.generateSecret(keySpec)
    val cipher = Cipher.getInstance("PBEWithSHAAnd3-KeyTripleDES-CBC", BouncyCastleProvider.PROVIDER_NAME)
    cipher.init(Cipher.ENCRYPT_MODE, key)
    return cipher.doFinal(plaintext)
}

fun desedeWithBouncyCastleLightweight(): ByteArray {
    val keyGenerator = DESedeKeyGenerator()
    keyGenerator.init(KeyGenerationParameters(SecureRandom(), 192))
    val key = keyGenerator.generateKey()
    val cipher = PaddedBufferedBlockCipher(CBCBlockCipher.newInstance(DESedeEngine()), PKCS7Padding())
    cipher.init(true, ParametersWithIV(DESedeParameters(key), randomBytes(8)))
    val output = ByteArray(cipher.getOutputSize(plaintext.size))
    var length = cipher.processBytes(plaintext, 0, plaintext.size, output, 0)
    length += cipher.doFinal(output, length)
    return output.copyOf(length)
}

fun desedeCmacWithBouncyCastleLightweight(): ByteArray {
    val mac = CMac(DESedeEngine())
    mac.init(DESedeParameters(randomBytes(24)))
    mac.update(plaintext, 0, plaintext.size)
    val output = ByteArray(mac.macSize)
    mac.doFinal(output, 0)
    return output
}

fun desedeKeyWrapWithBouncyCastleLightweight(keyToWrap: ByteArray): ByteArray {
    val wrapEngine = DESedeWrapEngine()
    wrapEngine.init(true, ParametersWithIV(DESedeParameters(randomBytes(24)), randomBytes(8)))
    return wrapEngine.wrap(keyToWrap, 0, keyToWrap.size)
}

fun desedeWithBouncyCastleOpenPgpJca(passphrase: CharArray): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val encryptorBuilder = JcePGPDataEncryptorBuilder(SymmetricKeyAlgorithmTags.TRIPLE_DES)
        .setWithIntegrityPacket(true)
        .setSecureRandom(SecureRandom())
        .setProvider(BouncyCastleProvider.PROVIDER_NAME)
    val generator = PGPEncryptedDataGenerator(encryptorBuilder)
    generator.addMethod(JcePBEKeyEncryptionMethodGenerator(passphrase).setProvider(BouncyCastleProvider.PROVIDER_NAME))
    return writeLiteralData(generator)
}

fun desedeWithBouncyCastleOpenPgpLightweight(passphrase: CharArray): ByteArray {
    val encryptorBuilder = BcPGPDataEncryptorBuilder(SymmetricKeyAlgorithmTags.TRIPLE_DES)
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

fun desedeWithBouncyCastleCms(recipient: X509Certificate): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val generator = CMSEnvelopedDataGenerator()
    generator.addRecipientInfoGenerator(JceKeyTransRecipientInfoGenerator(recipient).setProvider(BouncyCastleProvider.PROVIDER_NAME))
    val contentEncryptor = JceCMSContentEncryptorBuilder(CMSAlgorithm.DES_EDE3_CBC)
        .setProvider(BouncyCastleProvider.PROVIDER_NAME)
        .build()
    return generator.generate(CMSProcessableByteArray(plaintext), contentEncryptor).encoded
}

fun desedeWithBouncyCastlePemEncryptor(keyPair: KeyPair, password: CharArray): String {
    Security.addProvider(BouncyCastleProvider())
    val encryptor = JcePEMEncryptorBuilder("DES-EDE3-CBC")
        .setProvider(BouncyCastleProvider.PROVIDER_NAME)
        .build(password)
    val pem = StringWriter()
    JcaPEMWriter(pem).use { it.writeObject(keyPair.private, encryptor) }
    return pem.toString()
}

fun desedeWithBouncyCastlePkcs8Encryptor(keyPair: KeyPair, password: CharArray): String {
    Security.addProvider(BouncyCastleProvider())
    val encryptor = JceOpenSSLPKCS8EncryptorBuilder(PKCS8Generator.DES3_CBC)
        .setProvider(BouncyCastleProvider.PROVIDER_NAME)
        .setPassword(password)
        .build()
    val pem = StringWriter()
    JcaPEMWriter(pem).use { it.writeObject(JcaPKCS8Generator(keyPair.private, encryptor)) }
    return pem.toString()
}

fun desedeWithAndroidKeystore(): ByteArray {
    val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_3DES, "AndroidKeyStore")
    val keySpec = KeyGenParameterSpec.Builder("desede-key", KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
        .setKeySize(168)
        .setBlockModes(KeyProperties.BLOCK_MODE_CBC)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_PKCS7)
        .build()
    keyGenerator.init(keySpec)
    val key = keyGenerator.generateKey()
    val transformation = "${KeyProperties.KEY_ALGORITHM_3DES}/${KeyProperties.BLOCK_MODE_CBC}/${KeyProperties.ENCRYPTION_PADDING_PKCS7}"
    val cipher = Cipher.getInstance(transformation)
    cipher.init(Cipher.ENCRYPT_MODE, key)
    return cipher.doFinal(plaintext)
}

fun desedeWithJasyptStandardPbeEncryptor(): String {
    val encryptor = StandardPBEStringEncryptor()
    encryptor.setAlgorithm("PBEWithMD5AndTripleDES")
    encryptor.setPassword("sample-password")
    return encryptor.encrypt("sample plaintext")
}

fun desedeWithJasyptStrongTextEncryptor(): String {
    val encryptor = StrongTextEncryptor()
    encryptor.setPassword("sample-password")
    return encryptor.encrypt("sample plaintext")
}

fun desedeWithApacheShiro(): String {
    val cipherService = DefaultBlockCipherService("DESede")
    cipherService.setKeySize(168)
    cipherService.setInitializationVectorSize(64)
    cipherService.setMode(OperationMode.CBC)
    cipherService.setPaddingScheme(PaddingScheme.PKCS5)
    val key = cipherService.generateNewKey(168)
    return cipherService.encrypt(plaintext, key.encoded).toBase64()
}
