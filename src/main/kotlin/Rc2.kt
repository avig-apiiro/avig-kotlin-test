package crypto.rc2

import java.io.ByteArrayOutputStream
import java.security.AlgorithmParameters
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Security
import java.security.cert.X509Certificate
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.PBEParameterSpec
import javax.crypto.spec.RC2ParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cms.CMSAlgorithm
import org.bouncycastle.cms.CMSEnvelopedDataGenerator
import org.bouncycastle.cms.CMSProcessableByteArray
import org.bouncycastle.cms.bc.BcCMSContentEncryptorBuilder
import org.bouncycastle.cms.bc.BcRSAKeyTransRecipientInfoGenerator
import org.bouncycastle.cms.jcajce.JceCMSContentEncryptorBuilder
import org.bouncycastle.cms.jcajce.JceKeyTransRecipientInfoGenerator
import org.bouncycastle.crypto.engines.RC2Engine
import org.bouncycastle.crypto.engines.RC2WrapEngine
import org.bouncycastle.crypto.macs.CBCBlockCipherMac
import org.bouncycastle.crypto.modes.CBCBlockCipher
import org.bouncycastle.crypto.paddings.PKCS7Padding
import org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher
import org.bouncycastle.crypto.params.ParametersWithIV
import org.bouncycastle.crypto.params.RC2Parameters
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfoBuilder
import org.bouncycastle.pkcs.bc.BcPKCS12PBEOutputEncryptorBuilder
import org.bouncycastle.pkcs.jcajce.JcaPKCS8EncryptedPrivateKeyInfoBuilder
import org.bouncycastle.pkcs.jcajce.JcePKCSPBEOutputEncryptorBuilder
import org.jasypt.encryption.pbe.StandardPBEStringEncryptor

private val plaintext = "sample plaintext".toByteArray()
private val password = "sample-password".toCharArray()

private fun randomBytes(size: Int): ByteArray = ByteArray(size).also { SecureRandom().nextBytes(it) }

private fun samplePrivateKey(): PrivateKey {
    val keyPairGenerator = KeyPairGenerator.getInstance("RSA")
    keyPairGenerator.initialize(2048)
    return keyPairGenerator.generateKeyPair().private
}

fun rc2WithJcaKeyGenerator(): ByteArray {
    val keyGenerator = KeyGenerator.getInstance("RC2")
    keyGenerator.init(128)
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("RC2/CBC/PKCS5Padding")
    cipher.init(Cipher.ENCRYPT_MODE, key, RC2ParameterSpec(128, randomBytes(8)))
    val parameters = AlgorithmParameters.getInstance("RC2")
    parameters.init(cipher.parameters.encoded)
    return cipher.doFinal(plaintext)
}

fun rc2WithJcaSecretKeySpec(): ByteArray {
    val key = SecretKeySpec(randomBytes(16), "RC2")
    val cipher = Cipher.getInstance("RC2/ECB/PKCS5Padding")
    cipher.init(Cipher.ENCRYPT_MODE, key)
    return cipher.doFinal(plaintext)
}

fun rc2WithJcaPasswordBasedEncryption(): ByteArray {
    val salt = randomBytes(8)
    val key = SecretKeyFactory.getInstance("PBEWithSHA1AndRC2_128").generateSecret(PBEKeySpec(password))
    val cipher = Cipher.getInstance("PBEWithSHA1AndRC2_128")
    cipher.init(Cipher.ENCRYPT_MODE, key, PBEParameterSpec(salt, 1000))
    return cipher.doFinal(plaintext)
}

fun rc2WithJdkPkcs12KeyStore(certificate: X509Certificate): ByteArray {
    Security.setProperty("keystore.pkcs12.certProtectionAlgorithm", "PBEWithSHA1AndRC2_40")
    val keyStore = KeyStore.getInstance("PKCS12")
    keyStore.load(null, null)
    keyStore.setCertificateEntry("sample", certificate)
    return ByteArrayOutputStream().use { output ->
        keyStore.store(output, password)
        output.toByteArray()
    }
}

fun rc2WithBouncyCastleProvider(): Pair<ByteArray, ByteArray> {
    Security.addProvider(BouncyCastleProvider())
    val keyGenerator = KeyGenerator.getInstance("RC2", "BC")
    keyGenerator.init(128)
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("RC2/CBC/PKCS7Padding", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, key, RC2ParameterSpec(128, randomBytes(8)))
    val encrypted = cipher.doFinal(plaintext)
    val mac = Mac.getInstance("RC2MAC", "BC")
    mac.init(key)
    return encrypted to mac.doFinal(plaintext)
}

fun rc2PasswordBasedEncryptionWithBouncyCastleProvider(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val salt = randomBytes(8)
    val keyFactory = SecretKeyFactory.getInstance("PBEWITHSHAAND40BITRC2-CBC", "BC")
    val key = keyFactory.generateSecret(PBEKeySpec(password))
    val cipher = Cipher.getInstance("PBEWITHSHAAND40BITRC2-CBC", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, key, PBEParameterSpec(salt, 2048))
    return cipher.doFinal(plaintext)
}

fun rc2KeyWrapWithBouncyCastleProvider(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyGenerator = KeyGenerator.getInstance("RC2", "BC")
    keyGenerator.init(128)
    val keyEncryptionKey = keyGenerator.generateKey()
    val keyToWrap = SecretKeySpec(randomBytes(16), "RC2")
    val cipher = Cipher.getInstance("RC2WRAP", "BC")
    cipher.init(Cipher.WRAP_MODE, keyEncryptionKey)
    return cipher.wrap(keyToWrap)
}

fun rc2WithBouncyCastleLightweight(): ByteArray {
    val cipher = PaddedBufferedBlockCipher(CBCBlockCipher.newInstance(RC2Engine()), PKCS7Padding())
    cipher.init(true, ParametersWithIV(RC2Parameters(randomBytes(16), 128), randomBytes(8)))
    val output = ByteArray(cipher.getOutputSize(plaintext.size))
    var length = cipher.processBytes(plaintext, 0, plaintext.size, output, 0)
    length += cipher.doFinal(output, length)
    return output.copyOf(length)
}

fun rc2KeyWrapWithBouncyCastleLightweight(): ByteArray {
    val keyToWrap = randomBytes(16)
    val wrapEngine = RC2WrapEngine()
    wrapEngine.init(true, ParametersWithIV(RC2Parameters(randomBytes(16)), randomBytes(8)))
    return wrapEngine.wrap(keyToWrap, 0, keyToWrap.size)
}

fun rc2CbcMacWithBouncyCastleLightweight(): ByteArray {
    val mac = CBCBlockCipherMac(RC2Engine())
    mac.init(RC2Parameters(randomBytes(16), 128))
    mac.update(plaintext, 0, plaintext.size)
    val output = ByteArray(mac.macSize)
    mac.doFinal(output, 0)
    return output
}

fun rc2WithBouncyCastleCmsJce(recipient: X509Certificate): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val generator = CMSEnvelopedDataGenerator()
    generator.addRecipientInfoGenerator(JceKeyTransRecipientInfoGenerator(recipient).setProvider("BC"))
    val encryptor = JceCMSContentEncryptorBuilder(CMSAlgorithm.RC2_CBC, 128).setProvider("BC").build()
    return generator.generate(CMSProcessableByteArray(plaintext), encryptor).encoded
}

fun rc2WithBouncyCastleCmsLightweight(recipient: X509Certificate): ByteArray {
    val generator = CMSEnvelopedDataGenerator()
    generator.addRecipientInfoGenerator(BcRSAKeyTransRecipientInfoGenerator(X509CertificateHolder(recipient.encoded)))
    val encryptor = BcCMSContentEncryptorBuilder(CMSAlgorithm.RC2_CBC, 128).build()
    return generator.generate(CMSProcessableByteArray(plaintext), encryptor).encoded
}

fun rc2WithBouncyCastlePkcs8Jce(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val encryptor = JcePKCSPBEOutputEncryptorBuilder(PKCSObjectIdentifiers.pbeWithSHAAnd128BitRC2_CBC)
        .setProvider("BC")
        .build(password)
    return JcaPKCS8EncryptedPrivateKeyInfoBuilder(samplePrivateKey()).build(encryptor).encoded
}

fun rc2WithBouncyCastlePkcs12Lightweight(): ByteArray {
    val encryptor = BcPKCS12PBEOutputEncryptorBuilder(
        PKCSObjectIdentifiers.pbeWithSHAAnd40BitRC2_CBC,
        CBCBlockCipher.newInstance(RC2Engine()),
    ).build(password)
    val privateKeyInfo = PrivateKeyInfo.getInstance(samplePrivateKey().encoded)
    return PKCS8EncryptedPrivateKeyInfoBuilder(privateKeyInfo).build(encryptor).encoded
}

fun rc2WithJasyptStandardPbeEncryptor(): String {
    val encryptor = StandardPBEStringEncryptor()
    encryptor.setAlgorithm("PBEWithSHA1AndRC2_40")
    encryptor.setPassword("sample-password")
    return encryptor.encrypt("sample plaintext")
}
