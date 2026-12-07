package crypto.dsa

import com.jcraft.jsch.JSch
import com.jcraft.jsch.KeyPair
import dev.whyoleg.cryptography.BinarySize.Companion.bits
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.DSA
import dev.whyoleg.cryptography.algorithms.SHA256
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.AlgorithmParameterGenerator
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.spec.DSAGenParameterSpec
import java.security.spec.DSAParameterSpec
import java.security.spec.DSAPublicKeySpec
import java.util.Date
import javax.xml.crypto.dsig.CanonicalizationMethod
import javax.xml.crypto.dsig.DigestMethod
import javax.xml.crypto.dsig.SignatureMethod
import javax.xml.crypto.dsig.Transform
import javax.xml.crypto.dsig.XMLSignatureFactory
import javax.xml.crypto.dsig.dom.DOMSignContext
import javax.xml.crypto.dsig.spec.C14NMethodParameterSpec
import javax.xml.crypto.dsig.spec.TransformParameterSpec
import javax.xml.parsers.DocumentBuilderFactory
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyPacket
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.DSAKeyPairGenerator
import org.bouncycastle.crypto.generators.DSAParametersGenerator
import org.bouncycastle.crypto.params.DSAKeyGenerationParameters
import org.bouncycastle.crypto.params.DSAParameterGenerationParameters
import org.bouncycastle.crypto.params.DSAParameters
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.crypto.signers.DSADigestSigner
import org.bouncycastle.crypto.signers.DSASigner
import org.bouncycastle.crypto.signers.HMacDSAKCalculator
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureGenerator
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPKeyPair
import org.bouncycastle.operator.DefaultDigestAlgorithmIdentifierFinder
import org.bouncycastle.operator.DefaultSignatureAlgorithmIdentifierFinder
import org.bouncycastle.operator.bc.BcDSAContentSignerBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

private val message = "sample message".toByteArray()

fun dsaWithJcaSignature(): ByteArray {
    val keyPairGenerator = KeyPairGenerator.getInstance("DSA")
    keyPairGenerator.initialize(2048)
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SHA256withDSA")
    signer.initSign(keyPair.private)
    signer.update(message)
    return signer.sign()
}

fun dsaWithJcaGeneratedDomainParameters(): ByteArray {
    val parameterGenerator = AlgorithmParameterGenerator.getInstance("DSA")
    parameterGenerator.init(DSAGenParameterSpec(3072, 256), SecureRandom())
    val domainParameters = parameterGenerator.generateParameters().getParameterSpec(DSAParameterSpec::class.java)
    val keyPairGenerator = KeyPairGenerator.getInstance("DSA")
    keyPairGenerator.initialize(domainParameters)
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SHA256withDSAinP1363Format")
    signer.initSign(keyPair.private)
    signer.update(message)
    return signer.sign()
}

fun dsaWithJcaKeyFactory(): Boolean {
    val keyPairGenerator = KeyPairGenerator.getInstance("DSA")
    keyPairGenerator.initialize(2048)
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SHA256withDSA")
    signer.initSign(keyPair.private)
    signer.update(message)
    val signature = signer.sign()

    val keyFactory = KeyFactory.getInstance("DSA")
    val publicKeySpec = keyFactory.getKeySpec(keyPair.public, DSAPublicKeySpec::class.java)
    val publicKey = keyFactory.generatePublic(DSAPublicKeySpec(publicKeySpec.y, publicKeySpec.p, publicKeySpec.q, publicKeySpec.g))
    val verifier = Signature.getInstance("SHA256withDSA")
    verifier.initVerify(publicKey)
    verifier.update(message)
    return verifier.verify(signature)
}

fun dsaWithBouncyCastleProviderDeterministic(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("DSA", "BC")
    keyPairGenerator.initialize(2048)
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SHA256withDETDSA", "BC")
    signer.initSign(keyPair.private)
    signer.update(message)
    return signer.sign()
}

private fun generateBouncyCastleDsaParameters(): DSAParameters {
    val parametersGenerator = DSAParametersGenerator(SHA256Digest())
    parametersGenerator.init(DSAParameterGenerationParameters(2048, 256, 80, SecureRandom()))
    return parametersGenerator.generateParameters()
}

fun dsaWithBouncyCastleLightweight(): Array<BigInteger> {
    val parametersGenerator = DSAParametersGenerator(SHA256Digest())
    parametersGenerator.init(DSAParameterGenerationParameters(2048, 256, 80, SecureRandom()))
    val domainParameters = parametersGenerator.generateParameters()
    val keyPairGenerator = DSAKeyPairGenerator()
    keyPairGenerator.init(DSAKeyGenerationParameters(SecureRandom(), domainParameters))
    val keyPair = keyPairGenerator.generateKeyPair()

    val digest = SHA256Digest()
    val hash = ByteArray(digest.digestSize)
    digest.update(message, 0, message.size)
    digest.doFinal(hash, 0)

    val signer = DSASigner()
    signer.init(true, ParametersWithRandom(keyPair.private, SecureRandom()))
    return signer.generateSignature(hash)
}

fun dsaWithBouncyCastleLightweightDeterministic(): ByteArray {
    val keyPairGenerator = DSAKeyPairGenerator()
    keyPairGenerator.init(DSAKeyGenerationParameters(SecureRandom(), generateBouncyCastleDsaParameters()))
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = DSADigestSigner(DSASigner(HMacDSAKCalculator(SHA256Digest())), SHA256Digest())
    signer.init(true, keyPair.private)
    signer.update(message, 0, message.size)
    return signer.generateSignature()
}

fun dsaWithBouncyCastleX509Certificate(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("DSA", "BC")
    keyPairGenerator.initialize(2048)
    val keyPair = keyPairGenerator.generateKeyPair()
    val contentSigner = JcaContentSignerBuilder("SHA256withDSA").setProvider("BC").build(keyPair.private)
    val subject = X500Name("CN=sample")
    val now = System.currentTimeMillis()
    val certificate = JcaX509v3CertificateBuilder(
        subject,
        BigInteger.valueOf(now),
        Date(now),
        Date(now + 86_400_000L),
        subject,
        keyPair.public,
    ).build(contentSigner)
    return certificate.encoded
}

fun dsaWithBouncyCastleBcContentSigner(): ByteArray {
    val keyPairGenerator = DSAKeyPairGenerator()
    keyPairGenerator.init(DSAKeyGenerationParameters(SecureRandom(), generateBouncyCastleDsaParameters()))
    val keyPair = keyPairGenerator.generateKeyPair()
    val signatureAlgorithm = DefaultSignatureAlgorithmIdentifierFinder().find("SHA256withDSA")
    val digestAlgorithm = DefaultDigestAlgorithmIdentifierFinder().find(signatureAlgorithm)
    val contentSigner = BcDSAContentSignerBuilder(signatureAlgorithm, digestAlgorithm).build(keyPair.private)
    contentSigner.outputStream.use { it.write(message) }
    return contentSigner.signature
}

fun dsaWithBouncyCastleOpenPgp(): ByteArray {
    Security.addProvider(BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("DSA", "BC")
    keyPairGenerator.initialize(2048)
    val pgpKeyPair = JcaPGPKeyPair(PublicKeyPacket.VERSION_4, PublicKeyAlgorithmTags.DSA, keyPairGenerator.generateKeyPair(), Date())
    val contentSignerBuilder = JcaPGPContentSignerBuilder(PublicKeyAlgorithmTags.DSA, HashAlgorithmTags.SHA256).setProvider("BC")
    val signatureGenerator = PGPSignatureGenerator(contentSignerBuilder, pgpKeyPair.publicKey)
    signatureGenerator.init(PGPSignature.BINARY_DOCUMENT, pgpKeyPair.privateKey)
    signatureGenerator.update(message)
    return signatureGenerator.generate().encoded
}

fun dsaWithCryptographyKotlin(): ByteArray {
    val dsa = CryptographyProvider.Default.get(DSA)
    val domainParameters = dsa.parametersGenerator(2048.bits, 256.bits).generateParametersBlocking()
    val keyPair = domainParameters.keyPairGenerator().generateKeyBlocking()
    val signature = keyPair.privateKey.signatureGenerator(SHA256, DSA.SignatureFormat.DER).generateSignatureBlocking(message)
    keyPair.publicKey.signatureVerifier(SHA256, DSA.SignatureFormat.DER).verifySignatureBlocking(message, signature)
    return signature
}

fun dsaWithJsch(): ByteArray {
    val keyPair = KeyPair.genKeyPair(JSch(), KeyPair.DSA, 1024)
    val publicKey = ByteArrayOutputStream()
    keyPair.writePublicKey(publicKey, "sample")
    check(publicKey.size() > 0)
    return keyPair.getSignature(message)
}

fun dsaWithXmlDigitalSignature(): String {
    val keyPairGenerator = KeyPairGenerator.getInstance("DSA")
    keyPairGenerator.initialize(2048)
    val keyPair = keyPairGenerator.generateKeyPair()

    val documentBuilderFactory = DocumentBuilderFactory.newInstance()
    documentBuilderFactory.isNamespaceAware = true
    val document = documentBuilderFactory.newDocumentBuilder().newDocument()
    document.appendChild(document.createElement("sample"))

    val signatureFactory = XMLSignatureFactory.getInstance("DOM")
    val reference = signatureFactory.newReference(
        "",
        signatureFactory.newDigestMethod(DigestMethod.SHA256, null),
        listOf(signatureFactory.newTransform(Transform.ENVELOPED, null as TransformParameterSpec?)),
        null,
        null,
    )
    val signedInfo = signatureFactory.newSignedInfo(
        signatureFactory.newCanonicalizationMethod(CanonicalizationMethod.INCLUSIVE, null as C14NMethodParameterSpec?),
        signatureFactory.newSignatureMethod(SignatureMethod.DSA_SHA256, null),
        listOf(reference),
    )
    val keyInfoFactory = signatureFactory.keyInfoFactory
    val keyInfo = keyInfoFactory.newKeyInfo(listOf(keyInfoFactory.newKeyValue(keyPair.public)))
    signatureFactory.newXMLSignature(signedInfo, keyInfo).sign(DOMSignContext(keyPair.private, document.documentElement))
    return document.documentElement.lastChild.textContent
}
