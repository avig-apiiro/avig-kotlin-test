package crypto.eddsa

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.google.crypto.tink.KeyTemplates
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.PublicKeySign
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.signature.Ed25519Parameters
import com.google.crypto.tink.signature.PredefinedSignatureParameters
import com.google.crypto.tink.signature.SignatureConfig
import com.google.crypto.tink.subtle.Ed25519Sign
import com.goterl.lazysodium.LazySodiumJava
import com.goterl.lazysodium.SodiumJava
import com.goterl.lazysodium.interfaces.Sign
import com.ionspin.kotlin.crypto.LibsodiumInitializer
import com.ionspin.kotlin.crypto.signature.Signature as SodiumSignature
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.JWSObject
import com.nimbusds.jose.Payload
import com.nimbusds.jose.crypto.Ed25519Signer as NimbusEd25519Signer
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.gen.OctetKeyPairGenerator
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.EdDSA
import io.jsonwebtoken.Jwts
import io.jsonwebtoken.security.Jwks
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.NamedParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Date
import net.i2p.crypto.eddsa.EdDSAEngine
import net.i2p.crypto.eddsa.EdDSAPrivateKey
import net.i2p.crypto.eddsa.spec.EdDSANamedCurveTable
import net.i2p.crypto.eddsa.spec.EdDSAPrivateKeySpec
import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyPacket
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator
import org.bouncycastle.crypto.generators.Ed448KeyPairGenerator
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed448KeyGenerationParameters
import org.bouncycastle.crypto.params.Ed448PrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.crypto.signers.Ed25519ctxSigner
import org.bouncycastle.crypto.signers.Ed448Signer
import org.bouncycastle.crypto.signers.Ed448phSigner
import org.bouncycastle.jcajce.spec.EdDSAParameterSpec
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.math.ec.rfc8032.Ed25519
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureGenerator
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPKeyPair

private val message = "sample message".toByteArray()
private val signingContext = "sample context".toByteArray()

fun eddsaWithJca(): ByteArray {
    val keyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
    val signature = Signature.getInstance("Ed25519")
    signature.initSign(keyPair.private)
    signature.update(message)
    return signature.sign()
}

fun eddsaWithJcaNamedParameterSpec(): ByteArray {
    val keyPairGenerator = KeyPairGenerator.getInstance("EdDSA")
    keyPairGenerator.initialize(NamedParameterSpec("Ed448"))
    val keyPair = keyPairGenerator.generateKeyPair()
    val signature = Signature.getInstance("EdDSA")
    signature.initSign(keyPair.private)
    signature.update(message)
    return signature.sign()
}

fun eddsaWithJcaKeyFactory(pkcs8PrivateKey: ByteArray): ByteArray {
    val privateKey = KeyFactory.getInstance("Ed25519").generatePrivate(PKCS8EncodedKeySpec(pkcs8PrivateKey))
    val signature = Signature.getInstance("Ed25519")
    signature.initSign(privateKey)
    signature.update(message)
    return signature.sign()
}

fun eddsaWithJcaBouncyCastleProvider(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("EdDSA", "BC")
    keyPairGenerator.initialize(EdDSAParameterSpec(EdDSAParameterSpec.Ed448))
    val keyPair = keyPairGenerator.generateKeyPair()
    val signature = Signature.getInstance("Ed448", "BC")
    signature.initSign(keyPair.private)
    signature.update(message)
    return signature.sign()
}

fun eddsaWithBouncyCastleLightweight(): ByteArray {
    val keyPairGenerator = Ed25519KeyPairGenerator()
    keyPairGenerator.init(Ed25519KeyGenerationParameters(SecureRandom()))
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Ed25519Signer()
    signer.init(true, keyPair.private)
    signer.update(message, 0, message.size)
    return signer.generateSignature()
}

fun eddsaWithBouncyCastleLightweightEd448(): ByteArray {
    val privateKey = Ed448PrivateKeyParameters(SecureRandom())
    val signer = Ed448Signer(signingContext)
    signer.init(true, privateKey)
    signer.update(message, 0, message.size)
    return signer.generateSignature()
}

fun eddsaContextWithBouncyCastleLightweight(): ByteArray {
    val privateKey = Ed25519PrivateKeyParameters(SecureRandom())
    val signer = Ed25519ctxSigner(signingContext)
    signer.init(true, privateKey)
    signer.update(message, 0, message.size)
    return signer.generateSignature()
}

fun eddsaPrehashWithBouncyCastleLightweight(): ByteArray {
    val keyPairGenerator = Ed448KeyPairGenerator()
    keyPairGenerator.init(Ed448KeyGenerationParameters(SecureRandom()))
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Ed448phSigner(signingContext)
    signer.init(true, keyPair.private)
    signer.update(message, 0, message.size)
    return signer.generateSignature()
}

fun eddsaWithBouncyCastleRfc8032(): ByteArray {
    val privateKey = ByteArray(Ed25519.SECRET_KEY_SIZE)
    Ed25519.generatePrivateKey(SecureRandom(), privateKey)
    val publicKey = ByteArray(Ed25519.PUBLIC_KEY_SIZE)
    Ed25519.generatePublicKey(privateKey, 0, publicKey, 0)
    val signature = ByteArray(Ed25519.SIGNATURE_SIZE)
    Ed25519.sign(privateKey, 0, publicKey, 0, message, 0, message.size, signature, 0)
    return signature
}

fun eddsaWithBouncyCastleOpenPgp(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyPair = KeyPairGenerator.getInstance("Ed25519", "BC").generateKeyPair()
    val pgpKeyPair = JcaPGPKeyPair(PublicKeyPacket.VERSION_6, PublicKeyAlgorithmTags.Ed25519, keyPair, Date())
    val contentSignerBuilder = JcaPGPContentSignerBuilder(PublicKeyAlgorithmTags.Ed25519, HashAlgorithmTags.SHA512)
        .setProvider("BC")
    val signatureGenerator = PGPSignatureGenerator(contentSignerBuilder, pgpKeyPair.publicKey)
    signatureGenerator.init(PGPSignature.BINARY_DOCUMENT, pgpKeyPair.privateKey)
    signatureGenerator.update(message)
    return signatureGenerator.generate().encoded
}

fun eddsaWithGoogleTinkKeyTemplate(): ByteArray {
    SignatureConfig.register()
    val privateHandle = KeysetHandle.generateNew(KeyTemplates.get("ED25519"))
    val signer = privateHandle.getPrimitive(RegistryConfiguration.get(), PublicKeySign::class.java)
    return signer.sign(message)
}

fun eddsaWithGoogleTinkParameters(): ByteArray {
    SignatureConfig.register()
    val parameters = Ed25519Parameters.create(Ed25519Parameters.Variant.NO_PREFIX)
    val privateHandle = KeysetHandle.generateNew(parameters)
    val signer = privateHandle.getPrimitive(RegistryConfiguration.get(), PublicKeySign::class.java)
    return signer.sign(message)
}

fun eddsaWithGoogleTinkPredefinedParameters(): ByteArray {
    SignatureConfig.register()
    val privateHandle = KeysetHandle.generateNew(PredefinedSignatureParameters.ED25519)
    val signer = privateHandle.getPrimitive(RegistryConfiguration.get(), PublicKeySign::class.java)
    return signer.sign(message)
}

fun eddsaWithGoogleTinkSubtle(): ByteArray {
    val keyPair = Ed25519Sign.KeyPair.newKeyPair()
    val signer = Ed25519Sign(keyPair.privateKey)
    return signer.sign(message)
}

fun eddsaWithNimbusJoseJwt(): String {
    val jwk = OctetKeyPairGenerator(Curve.Ed25519).keyID("sample-key").generate()
    val header = JWSHeader.Builder(JWSAlgorithm.Ed25519).keyID(jwk.keyID).build()
    val jwsObject = JWSObject(header, Payload("sample payload"))
    jwsObject.sign(NimbusEd25519Signer(jwk))
    return jwsObject.serialize()
}

fun eddsaWithJjwt(): String {
    val keyPair = Jwks.CRV.Ed25519.keyPair().build()
    return Jwts.builder()
        .subject("sample-subject")
        .signWith(keyPair.private, Jwts.SIG.EdDSA)
        .compact()
}

fun eddsaWithI2pEddsa(seed: ByteArray): ByteArray {
    val curveSpec = EdDSANamedCurveTable.getByName(EdDSANamedCurveTable.ED_25519)
    val privateKey = EdDSAPrivateKey(EdDSAPrivateKeySpec(seed, curveSpec))
    val engine = EdDSAEngine(MessageDigest.getInstance(curveSpec.hashAlgorithm))
    engine.initSign(privateKey)
    engine.update(message)
    return engine.sign()
}

fun eddsaWithAndroidKeystore(): ByteArray {
    val keyPairGenerator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
    val spec = KeyGenParameterSpec.Builder("sample-ed25519-key", KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
        .setAlgorithmParameterSpec(ECGenParameterSpec("ed25519"))
        .setDigests(KeyProperties.DIGEST_NONE)
        .build()
    keyPairGenerator.initialize(spec)
    val keyPair = keyPairGenerator.generateKeyPair()
    val signature = Signature.getInstance("Ed25519")
    signature.initSign(keyPair.private)
    signature.update(message)
    return signature.sign()
}

fun eddsaWithCryptographyKotlin(): ByteArray {
    val eddsa = CryptographyProvider.Default.get(EdDSA)
    val keyPair = eddsa.keyPairGenerator(EdDSA.Curve.Ed25519).generateKeyBlocking()
    return keyPair.privateKey.signatureGenerator().generateSignatureBlocking(message)
}

@OptIn(ExperimentalUnsignedTypes::class)
fun eddsaWithIonspinLibsodium(onSigned: (UByteArray) -> Unit) {
    LibsodiumInitializer.initializeWithCallback {
        val keyPair = SodiumSignature.keypair()
        val signature = SodiumSignature.detached(message.toUByteArray(), keyPair.secretKey)
        onSigned(signature)
    }
}

fun eddsaWithLazysodium(): String {
    val lazySodium = LazySodiumJava(SodiumJava())
    val keyPair = lazySodium.cryptoSignKeypair()
    return lazySodium.cryptoSignDetached("sample message", keyPair.secretKey)
}

fun eddsaWithLazysodiumNative(): ByteArray {
    val lazySodium = LazySodiumJava(SodiumJava())
    val publicKey = ByteArray(Sign.ED25519_PUBLICKEYBYTES)
    val secretKey = ByteArray(Sign.ED25519_SECRETKEYBYTES)
    lazySodium.cryptoSignKeypair(publicKey, secretKey)
    val signature = ByteArray(Sign.ED25519_BYTES)
    lazySodium.cryptoSignDetached(signature, message, message.size.toLong(), secretKey)
    return signature
}
