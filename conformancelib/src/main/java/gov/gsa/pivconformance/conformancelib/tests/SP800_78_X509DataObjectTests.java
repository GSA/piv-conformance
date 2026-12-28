package gov.gsa.pivconformance.conformancelib.tests;

import gov.gsa.pivconformance.conformancelib.configuration.ResultReference;

import java.security.AlgorithmParameters;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.*;
import java.util.stream.Stream;

import gov.gsa.pivconformance.conformancelib.configuration.ParameterizedArgumentsProvider;
import gov.gsa.pivconformance.conformancelib.utilities.ValidatorHelper;
import org.apache.commons.codec.binary.Hex;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.asn1.pkcs.RSASSAPSSparams;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.ECNamedCurveTable;
//import org.bouncycastle.asn1.x9.ECNamedCurveTable;
//import org.bouncycastle.asn1.x9.X9ECParameters;
//import org.bouncycastle.jce.interfaces.ECPublicKey;
//import org.bouncycastle.jce.spec.ECParameterSpec;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.jcajce.provider.asymmetric.rsa.KeyPairGeneratorSpi;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.TestReporter;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.ArgumentsSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import gov.gsa.pivconformance.conformancelib.utilities.AtomHelper;
import gov.gsa.pivconformance.cardlib.card.client.APDUConstants;
import gov.gsa.pivconformance.cardlib.card.client.X509CertificateDataObject;
import gov.gsa.pivconformance.cardlib.card.client.PIVDataObject;
import gov.gsa.pivconformance.cardlib.card.client.SignedPIVDataObject;

import static org.junit.jupiter.api.Assertions.*;

public class SP800_78_X509DataObjectTests {
	
	static Logger s_logger = LoggerFactory.getLogger(SP800_78_X509DataObjectTests.class);
	private static final byte[] DER_NULL_PARAMETERS = {5, 0};

	/*
X509_CERTIFICATE_FOR_PIV_AUTHENTICATION_OID:1.2.840.113549.1.1.1+NULL|1.2.840.10045.2.1+1.2.840.10045.3.1.7,
X509_CERTIFICATE_FOR_CARD_AUTHENTICATION_OID:1.2.840.113549.1.1.1+NULL|1.2.840.10045.2.1+1.2.840.10045.3.1.7,
X509_CERTIFICATE_FOR_DIGITAL_CERTIFICATE_OID:1.2.840.113549.1.1.1+NULL|1.2.840.10045.2.1+1.2.840.10045.3.1.7|1.2.840.10045.2.1+1.3.132.0.34,
X509_CERTIFICATE_FOR_KEY_MANAGEMENT_OID:1.2.840.113549.1.1.1+NULL|1.2.840.10045.2.1+1.2.840.10045.3.1.7|1.2.840.10045.2.1+1.3.132.0.34

Gets converted to:

Map<String, List<String, String>>
add("X509_CERTIFICATE_FOR_PIV_AUTHENTICATION_OID", new List<String>("1.2.840.113549.1.1.1+NULL","1.2.840.10045.2.1+1.2.840.10045.3.1.7");


	 * TODO: Evaluate this atom for suitability as a 78-3 table. Table 3-1
	 * establishes specific requirements for cryptographic algorithms and key sizes
	 * for each key type. In addition to the key sizes, keys must be generated using
	 * secure parameters. Rivest, Shamir, Adleman (RSA) keys must be generated using
	 * a public exponent of 65 537. Elliptic curve keys must correspond to one of
	 * the following recommended curves from [FIPS186]: + Curve P-256; or + Curve
	 * P-384. To promote interoperability, this specification further limits PIV
	 * Authentication and Card Authentication elliptic curve keys to a single curve
	 * (P-256).2 PIV cryptographic keys for digital signatures and key management
	 * may use P-256 or P-384, based on application requirements. There is no phase
	 * out date specified for either curve. If the PIV Card Application supports the
	 * virtual contact interface [SP800-73] and the digital signature key, the key
	 * management key, or any of the retired key management keys are elliptic curve
	 * keys corresponding to Curve P-384, then the PIV Secure Messaging key shall
	 * use P-384, otherwise it may use P-256 or P-384.
	 *  
	 *           Table 3-1. Algorithm and Key Size Requirements for PIV Key Types
	 * -----------------------------------+-----------------------------------------------
	 * PIV Key Type                       | Algorithms and Key Sizes PIV
	 * -----------------------------------+-----------------------------------------------
	 * PIV Authentication key             | RSA (2048 bits)
	 *                                    | ECDSA (Curve P-256)
	 * -----------------------------------+-----------------------------------------------
	 * Asymmetric Card Authentication key | RSA (2048 bits)
	 *                                    | ECDSA (Curve P-256)
	 * -----------------------------------+-----------------------------------------------
	 * Symmetric Card Authentication key  | 3TDEA3 AES-128, AES-192, or AES-256
	 * -----------------------------------+-----------------------------------------------
	 * Digital signature key              | RSA (2048 bits) 
	 *                                    | ECDSA (Curve P-256 or P-384)
	 * -----------------------------------+-----------------------------------------------
	 * Key Management Key                 | RSA key transport (2048 bits); 
	 *                                    | ECDH (Curve P-256 or P-384)
	 * -----------------------------------+-----------------------------------------------
	 * PIV Secure Messaging key           | ECDH (Curve P-256 or P-384)
	 * -----------------------------------+-----------------------------------------------
	 * 
	 */
	// The key size and types used are in accordance with Table 3-1 of SP80078.
	// Expect to see paramsString contain an containerOid:keyAlgorithmOid
    @DisplayName("SP800-78.1 test")
    @ParameterizedTest(name = "{index} => oid = {0}")
    //@MethodSource("sp800_78_x509TestProvider")
    @ArgumentsSource(ParameterizedArgumentsProvider.class)
    void sp800_78_Test_1(String oid, TestReporter reporter) {
    	
		PIVDataObject o = AtomHelper.getDataObject(oid);
		X509Certificate cert = AtomHelper.getCertificateForContainer(o);
		if(cert == null) {
			Exception e = new Exception("getCertificate returned a null");
			fail(e);
		}
		
		PublicKey pk = cert.getPublicKey();
		if(pk == null) {
			Exception e = new Exception("getPublicKey returned a null");
			fail(e);
		}
		
		String certAlgorithm = pk.getAlgorithm();
		if(certAlgorithm == null) {
			Exception e = new Exception("getAlgorithm returned a null");
			fail(e);
		}
		
		int keylen = 0;	
		if (certAlgorithm.compareTo("RSA") == 0) {
			RSAPublicKey rsaPk = (RSAPublicKey) pk;
			keylen = rsaPk.getModulus().bitLength();
			assertTrue((keylen == 2048 || keylen == 3072), keylen + " is an invalid key length");
		} else if (certAlgorithm.compareTo("EC") == 0) {
			java.security.interfaces.ECPublicKey ec = (java.security.interfaces.ECPublicKey) pk;
			keylen = ec.getParams().getCurve().getField().getFieldSize();
			assertTrue((keylen == 256 || keylen == 384), keylen + " is an invalid key length");
		}
		
		String curveFromCert = "";
		int modulus = 0;
		if(certAlgorithm.compareTo("RSA") == 0) {
			
			RSAPublicKey pk1 = (RSAPublicKey) pk;
			modulus = pk1.getModulus().bitLength();
			
		} else if(certAlgorithm.compareTo("EC") == 0) {
			
			ECPublicKey pk1 = (ECPublicKey) pk;
	        ECParameterSpec ecParameterSpec = pk1.getParams();
	      
	        for (Enumeration<?> names = ECNamedCurveTable.getNames(); names.hasMoreElements(); ) {
	        	
		        String name = (String)names.nextElement();
		        s_logger.debug("name = {}, spec = {}", name, ecParameterSpec.toString());
		        
		        if (ecParameterSpec.toString().matches(String.format("^.*%s.*$", name))) {
		        	curveFromCert = name;
		        	break;
		        }
	        }
		}
		
		String supportedCurve1 = "prime256v1";
		String supportedCurve2 = "prime384v1";	
		
		if(oid.compareTo(APDUConstants.X509_CERTIFICATE_FOR_PIV_AUTHENTICATION_OID) == 0) {
			
			if(certAlgorithm.compareTo("RSA") == 0) {
				//check key size
				assertTrue(modulus == 2048);
			}
			else if(certAlgorithm.compareTo("EC") == 0) {					      
			    //Confirm that the curve in the cert is prime256v1
			    assertTrue(supportedCurve1.compareTo(curveFromCert) == 0);
			}
			else {
				assertTrue(false);
			}
			
		} else if(oid.compareTo(APDUConstants.X509_CERTIFICATE_FOR_DIGITAL_SIGNATURE_OID) == 0) {
			
			if(certAlgorithm.compareTo("RSA") == 0) {
				//check key size
				assertTrue(modulus == 2048);
			}
			else if(certAlgorithm.compareTo("EC") == 0) {

			    //Confirm that the curve in the cert is prime256v1 or prime384v1
				assertTrue(supportedCurve1.compareTo(curveFromCert) == 0 || supportedCurve2.compareTo(curveFromCert) == 0);
			}
			else {
				assertTrue(false);
			}
		} else if(oid.compareTo(APDUConstants.X509_CERTIFICATE_FOR_KEY_MANAGEMENT_OID) == 0) {
			
			if(certAlgorithm.compareTo("RSA") == 0) {
				//check key size
				assertTrue(modulus == 2048);
			}
			else if(certAlgorithm.compareTo("EC") == 0) {
			    //Confirm that the curve in the cert is prime256v1 or prime384v1
				assertTrue(supportedCurve1.compareTo(curveFromCert) == 0 || supportedCurve2.compareTo(curveFromCert) == 0);
			}
			else {
				assertTrue(false);
			}
			
		} else if(oid.compareTo(APDUConstants.X509_CERTIFICATE_FOR_CARD_AUTHENTICATION_OID) == 0) {
		
			if(certAlgorithm.compareTo("RSA") == 0) {
				//check key size
				assertTrue(modulus == 2048);
			}
			else if(certAlgorithm.compareTo("EC") == 0) {
			    //Confirm that the curve in the cert is prime256v1 or prime384v1
				assertTrue(supportedCurve1.compareTo(curveFromCert) == 0);
			}
			else {
				assertTrue(false);
			}
		}
		else {
			// Let's for now assume this is a content signing cert. 
			// TODO: Make special block to handle content signing cert and SMCS (CVC)
		}
    }

    /**
     * Validates active PIV certificate public keys against SP 800-78-5 Section
     * 3.1, Table 1 (requirements through 2030). FIPS 201-3 Sections 4.2.2.1
     * through 4.2.2.5 define the corresponding PIV key uses. The legacy atom
     * above remains mapped to PIV-I and content-signing cases whose applicability
     * has not been changed by this PIV profile update.
     */
    @DisplayName("SP800-78.1 current PIV test")
    @ParameterizedTest(name = "{index} => oid = {0}")
    @ArgumentsSource(ParameterizedArgumentsProvider.class)
    @ResultReference(publication = "SP 800-78-5",
            location = "Section 3.1, Table 1, p. 6 (through 2030); Section 3.2.2, Tables 4 through 5, pp. 8 through 9",
            url = "https://csrc.nist.gov/pubs/sp/800/78/5/final",
            documentUrl = "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-78-5.pdf#page=15",
            excerpt = "In addition to the key sizes, keys must be generated using secure parameters. Rivest-Shamir-Adleman (RSA) keys must be generated using a public exponent of 65537. Elliptic curve keys must correspond to one of the following recommended curves from [FIPS186]:\n• Curve P-256 or\n• Curve P-384.",
            scope = "Checks active certificate public keys: RSA 2048/3072 with exponent 65537, or EC P-256/P-384 with the expected identifiers. Absent optional or conditional containers skip this field check; issuance conditions, other key uses and post-2030 policy are outside this case.")
    void sp800_78_Test_1_current(String oid, TestReporter reporter) {
        Set<String> activePivCertificateOids = Set.of(
                APDUConstants.X509_CERTIFICATE_FOR_PIV_AUTHENTICATION_OID,
                APDUConstants.X509_CERTIFICATE_FOR_DIGITAL_SIGNATURE_OID,
                APDUConstants.X509_CERTIFICATE_FOR_KEY_MANAGEMENT_OID,
                APDUConstants.X509_CERTIFICATE_FOR_CARD_AUTHENTICATION_OID);
        assertTrue(activePivCertificateOids.contains(oid),
                "SP800-78.1: unsupported container for the current PIV key profile: " + oid);

        if (AtomHelper.isOptionalAndAbsent(oid)) return;
        PIVDataObject object = AtomHelper.getDataObject(oid);
        assertNotNull(object, "SP800-78.1: certificate container is missing");
        X509Certificate certificate = AtomHelper.getCertificateForContainer(object);
        assertNotNull(certificate, "SP800-78.1: certificate could not be decoded");
        AlgorithmIdentifier subjectAlgorithm = ValidatorHelper.getEncodedSubjectPublicKeyAlgorithm(certificate);
        assertTrue(Set.of("1.2.840.113549.1.1.1", "1.2.840.10045.2.1")
                .contains(subjectAlgorithm.getAlgorithm().getId()),
                "SP800-78.1: subject public key algorithm identifier must be rsaEncryption or id-ecPublicKey");
        PublicKey publicKey = certificate.getPublicKey();
        assertNotNull(publicKey, "SP800-78.1: certificate public key is missing");

        if (publicKey instanceof RSAPublicKey) {
            RSAPublicKey rsa = (RSAPublicKey) publicKey;
            int modulusBits = rsa.getModulus().bitLength();
            assertTrue(modulusBits == 2048 || modulusBits == 3072,
                    "SP800-78.1: RSA modulus must be 2048 or 3072 bits through 2030; found "
                            + modulusBits);
            assertEquals(java.math.BigInteger.valueOf(65537), rsa.getPublicExponent(),
                    "SP800-78.1: RSA public exponent must be 65537");
            return;
        }

        if (publicKey instanceof ECPublicKey) {
            ASN1Encodable curve = subjectAlgorithm.getParameters();
            assertTrue(curve instanceof ASN1ObjectIdentifier
                    && Set.of("1.2.840.10045.3.1.7", "1.3.132.0.34")
                            .contains(((ASN1ObjectIdentifier) curve).getId()),
                    "SP800-78.1: EC key must use named curve P-256 or P-384");
            return;
        }

        fail("SP800-78.1: public key algorithm must be RSA or EC; found " + publicKey.getAlgorithm());
    }

    //Table 3-2 ECDSA Ensure that ECDSA key is curve P-256 or P-384
    // TODO: Refactor using Algorithm class
	//Curve P-256: ansip256r1 1.2.840.10045.3.1.7
	//ansip256r1 ::= { iso(1) member-body(2) us(840) ansi-X9-62(10045) curves(3) prime(1) 7 }
	//Curve P-384: ansip384r1 1.3.132.0.34
	//ansip384r1 ::= { iso(1) identified-organization(3) certicom(132) curve(0) 34 }
    @DisplayName("SP800-78.2 test")
    @ParameterizedTest(name = "{index} => oid = {0}")
    //@MethodSource("sp800_78_x509TestProvider")
    @ArgumentsSource(ParameterizedArgumentsProvider.class)
    void sp800_78_Test_2(String oid, TestReporter reporter) {
		fail("sp800_78_Test_2 not implemented");
    }
    
    /*
     * The signatureAlgorithm value is in accordance with Table 3-3 of SP80078.
     * If the algorithm value is id-RSASSA-PSS, verify that the signature->parameters
     * field is populated with SHA-256 (OID = 2.16.840.1.101.3.4.2.1) or SHA-384
     * (OID = 2.16.840.1.101.3.4.2.2). For the other RSA algorithms, the parameters
     * field is populated with NULL. For ECDSA, the parameters field is absent. This
     * atom might be weirdly abstracted but should work for all certificate containers.
     *
     * The PIV-I profiles use this atom. FBCA certificate profile 2.0, Section 2 and
     * Worksheets 9-11, permits RSA with SHA-384. FBCA CP Section 7.1.3 limits PIV-I to
     * the SP 800-78 algorithms, so SHA-512 remains excluded.
     */
    @DisplayName("SP800-78.3 test")
    @ParameterizedTest(name = "{index} => oid = {0}")
    //@MethodSource("sp800_78_x509TestProvider")
    @ArgumentsSource(ParameterizedArgumentsProvider.class)
	void sp800_78_Test_3(String oid, TestReporter reporter) {
    	PIVDataObject o = AtomHelper.getDataObject(oid);
		X509Certificate cert = AtomHelper.getCertificateForContainer(o);
		if(cert == null) {
			Exception e = new Exception("getCertificate returned a null");
			fail(e);
		}

		String sha256WithRSAEncryption = "1.2.840.113549.1.1.11";
		String sha384WithRSAEncryption = "1.2.840.113549.1.1.12";
		String rSASSA_PSS =  "1.2.840.113549.1.1.10";
		String ecdsaWithSHA256 = "1.2.840.10045.4.3.2";
		String ecdsaWithSHA384 = "1.2.840.10045.4.3.3";

		try {
			String signatureAlgOID = cert.getSigAlgOID();
			String name = cert.getSigAlgName();
			if (signatureAlgOID.compareTo(sha256WithRSAEncryption) == 0
					|| signatureAlgOID.compareTo(sha384WithRSAEncryption) == 0) {
				byte[] params = cert.getSigAlgParams();
                // RFC 4055 section 5: NULL and absent are equivalent for RSA SHA2 signatures.
                assertTrue(params == null || Arrays.equals(params, new byte[]{5, 0}),
                        "SP800-78.3: RSA SHA-256/384 signature parameters must be NULL or absent");
			} else if (signatureAlgOID.compareTo(rSASSA_PSS) == 0) {
				byte[] params = cert.getSigAlgParams();
				assertNotNull(params, "Parameters are not specified");
				AlgorithmParameters aps = AlgorithmParameters.getInstance(cert.getSigAlgName());
				assertNotNull(aps, "Algorithm parameters is null");
				aps.init(params);
				PSSParameterSpec pssps = aps.getParameterSpec(PSSParameterSpec.class);
				assertNotNull(pssps, "Parameter spec is null");
				String digestAlg = pssps.getDigestAlgorithm();
				String digest = digestAlg.toLowerCase(Locale.ROOT).replace("-", "");
				assertTrue(digest.equals("sha256") || digest.equals("sha384"),
						"SP800-78.3: RSA-PSS digest must be SHA-256 or SHA-384; found " + digestAlg);
			} else if (signatureAlgOID.compareTo(ecdsaWithSHA256) == 0
					|| signatureAlgOID.compareTo(ecdsaWithSHA384) == 0) {
				assertEcdsaParametersAbsent(cert,
						"Non-conformant signature algorithm OID: ECDSA parameters must be absent");
			} else {
				assertTrue(false, "Signature algorithm (" + signatureAlgOID + ") is not an allowable algorithm");
			}
		} catch (Exception e) {
			String msg = e.getMessage();
			s_logger.error(msg);
			fail(msg);
		}
	}

	// FIPS 201-3 Section 4.2 and SP 800-78-5 Section 3.2.1, Tables 2-3.
	// The current PIV case also covers CHUID: its CMS SignerInfo algorithm is
	// the object signature, whereas the embedded certificate has its own signature.
	@DisplayName("SP800-78.3 current PIV signature algorithm test")
	@ParameterizedTest(name = "{index} => oid = {0}")
	@ArgumentsSource(ParameterizedArgumentsProvider.class)
	@ResultReference(publication = "SP 800-78-5",
            location = "Section 3.2.1, Tables 2 through 3 and footnote 5, pp. 7 through 8 (through 2030)",
            url = "https://csrc.nist.gov/pubs/sp/800/78/5/final",
            documentUrl = "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-78-5.pdf#page=16",
            excerpt = "RSA signatures may use either the PKCS #1 v1.5 padding scheme or the Probabilistic Signature Scheme (PSS) padding, as specified in [FIPS186] through reference to [PKCS1].",
            scope = "Certificate routes check signature algorithm identifiers and parameters. The CHUID route also checks CMS signer/digest/key pairing and verifies its signature. Certificate trust and complete profiles are outside this case.")
	@ResultReference(publication = "RFC 4055",
            location = "Section 3.1 (PSS parameters); Section 5 (RSA SHA-2 parameters)",
            url = "https://www.rfc-editor.org/rfc/rfc4055.html#section-3.1",
            excerpt = "The parameters MUST be present when used in the algorithm identifier associated with a signature value.",
            containers = {"X509_CERTIFICATE_FOR_PIV_AUTHENTICATION_OID", "X509_CERTIFICATE_FOR_DIGITAL_SIGNATURE_OID", "X509_CERTIFICATE_FOR_KEY_MANAGEMENT_OID", "X509_CERTIFICATE_FOR_CARD_AUTHENTICATION_OID"},
            scope = "For RSA certificate signatures, checks NULL/absent SHA-2 parameters and encoded PSS parameters. This check does not verify the certificate signature.")
    @ResultReference(publication = "RFC 5758",
            location = "Section 3.2: ECDSA signature algorithm identifiers",
            url = "https://www.rfc-editor.org/rfc/rfc5758.html#section-3.2",
            excerpt = "the encoding MUST omit the parameters field.",
            containers = {"X509_CERTIFICATE_FOR_PIV_AUTHENTICATION_OID", "X509_CERTIFICATE_FOR_DIGITAL_SIGNATURE_OID", "X509_CERTIFICATE_FOR_KEY_MANAGEMENT_OID", "X509_CERTIFICATE_FOR_CARD_AUTHENTICATION_OID"},
            scope = "For ECDSA certificate signatures, checks that algorithm parameters are absent.")
    @ResultReference(publication = "RFC 3370",
            location = "Section 3.2, RSA",
            url = "https://www.rfc-editor.org/rfc/rfc3370.html#section-3.2",
            containers = {"CARD_HOLDER_UNIQUE_IDENTIFIER_OID"},
            scope = "When the CHUID CMS signature algorithm is rsaEncryption, its parameters field contains an explicit NULL.")
	void sp800_78_Test_3_current(String oid, TestReporter reporter) {
		if (AtomHelper.isOptionalAndAbsent(oid)) return;
		PIVDataObject object = AtomHelper.getDataObject(oid);
		if (object instanceof SignedPIVDataObject) {
			SignedPIVDataObject signed = (SignedPIVDataObject) object;
			CMSSignedData cms = AtomHelper.getSignedDataForObject(signed);
			X509Certificate signerCertificate = AtomHelper.getCertificateForContainer(object);
			reporter.publishEntry("Content-signing certificate signature algorithm", signerCertificate == null
					? "Unavailable" : signerCertificate.getSigAlgName() + " (" + signerCertificate.getSigAlgOID() + ")");
			assertNotNull(cms, "SP800-78.3 current: CMS signature is missing");
			assertEquals(1, cms.getSignerInfos().size(), "SP800-78.3 current: exactly one CMS signer is required");
			SignerInformation signer = cms.getSignerInfos().getSigners().iterator().next();
			String algorithm = signer.getEncryptionAlgOID();
			String digest = signer.getDigestAlgOID();
			byte[] parameters = signer.getEncryptionAlgParams();
			String digestName = switch (digest) {
				case "2.16.840.1.101.3.4.2.1" -> "SHA-256";
				case "2.16.840.1.101.3.4.2.2" -> "SHA-384";
				default -> "";
			};
			reporter.publishEntry("CHUID CMS digest", withOid(digestName, digest));
			if (algorithm.equals("1.2.840.113549.1.1.1")) {
				reportCmsParameters(reporter, algorithm, "rsaEncryption", "DER NULL (05 00)", parameters);
				assertTrue(digest.equals("2.16.840.1.101.3.4.2.1")
						|| digest.equals("2.16.840.1.101.3.4.2.2"),
						"SP800-78.3 current: RSA CMS digest must be SHA-256 or SHA-384");
				// RFC 3370 section 3.2 / RFC 8017: rsaEncryption parameters are NULL.
				assertTrue(Arrays.equals(parameters, DER_NULL_PARAMETERS),
						"SP800-78.3 current: RSA CMS signature parameters must be NULL");
			} else if (algorithm.equals("1.2.840.113549.1.1.10")) {
				reportCmsParameters(reporter, algorithm, "RSASSA-PSS",
						"Encoded RSASSA-PSS parameters with a hash matching the CMS digest", parameters);
				assertEquals(digest, pssDigest(parameters),
						"SP800-78.3 current: CMS PSS digest and parameters differ");
			} else if (algorithm.equals("1.2.840.10045.4.3.2")
						|| algorithm.equals("1.2.840.10045.4.3.3")) {
				boolean sha256 = algorithm.equals("1.2.840.10045.4.3.2");
				reportCmsParameters(reporter, algorithm, sha256 ? "ecdsa-with-SHA256" : "ecdsa-with-SHA384",
						"Absent", parameters);
				assertEquals(sha256
							? "2.16.840.1.101.3.4.2.1" : "2.16.840.1.101.3.4.2.2", digest,
							"SP800-78.3 current: CMS ECDSA signature and digest differ");
				assertNull(parameters, "SP800-78.3 current: ECDSA CMS signature parameters must be absent");
			} else {
				reportCmsParameters(reporter, algorithm, "", "No rule for this unsupported algorithm", parameters);
				fail("SP800-78.3 current: unsupported CMS signature algorithm " + algorithm);
			}
			assertNotNull(signerCertificate, "SP800-78.3 current: CMS signer certificate is missing");
			PublicKey signerKey = signerCertificate.getPublicKey();
			if (algorithm.equals("1.2.840.113549.1.1.1")
					|| algorithm.equals("1.2.840.113549.1.1.10")) {
				assertTrue(signerKey instanceof RSAPublicKey,
						"SP800-78.3 current: RSA CMS signature requires an RSA signer key");
				int bits = ((RSAPublicKey) signerKey).getModulus().bitLength();
				assertTrue(bits == 2048 || bits == 3072 || bits == 4096,
						"SP800-78.3 current: RSA CMS signer key must be 2048, 3072 or 4096 bits through 2030");
			} else {
				assertTrue(signerKey instanceof ECPublicKey,
						"SP800-78.3 current: ECDSA CMS signature requires an EC signer key");
				ASN1Encodable curve = ValidatorHelper.getEncodedSubjectPublicKeyAlgorithm(signerCertificate).getParameters();
				assertTrue(curve instanceof ASN1ObjectIdentifier
						&& Set.of("1.2.840.10045.3.1.7", "1.3.132.0.34")
							.contains(((ASN1ObjectIdentifier) curve).getId()),
						"SP800-78.3 current: ECDSA CMS signer must use named curve P-256 or P-384");
				int bits = ((ECPublicKey) signerKey).getParams().getCurve().getField().getFieldSize();
				int required = algorithm.equals("1.2.840.10045.4.3.2") ? 256 : 384;
				assertEquals(required, bits,
						"SP800-78.3 current: ECDSA CMS signer curve and digest must match Table 2");
			}
			assertTrue(signed.verifySignature(), "SP800-78.3 current: CMS signature does not verify");
			return;
		}

		// This certificate route checks signature OID and encoded parameters only.
		// Issuer-key pairing and certificate signature verification need issuer evidence.
		X509Certificate cert = AtomHelper.getCertificateForContainer(object);
		assertNotNull(cert, "SP800-78.3 current: certificate could not be decoded");
		String algorithm = cert.getSigAlgOID();
		byte[] parameters = cert.getSigAlgParams();
		if (algorithm.equals("1.2.840.113549.1.1.11")
				|| algorithm.equals("1.2.840.113549.1.1.12")) {
			assertTrue(parameters == null || Arrays.equals(parameters, new byte[]{5, 0}),
					"SP800-78.3 current: RSA SHA-256/384 parameters must be NULL or absent");
		} else if (algorithm.equals("1.2.840.113549.1.1.10")) {
			pssDigest(parameters);
		} else if (algorithm.equals("1.2.840.10045.4.3.2")
				|| algorithm.equals("1.2.840.10045.4.3.3")) {
			assertEcdsaParametersAbsent(cert, "SP800-78.3 current: ECDSA parameters must be absent");
		} else {
			fail("SP800-78.3 current: unsupported certificate signature algorithm " + algorithm);
		}
	}

	private static void reportCmsParameters(TestReporter reporter, String oid, String name,
			String expected, byte[] observed) {
		reporter.publishEntry("CHUID CMS signature algorithm", withOid(name, oid));
		reporter.publishEntry("Expected CMS signature parameters", expected);
		String value = "Absent";
		if (Arrays.equals(observed, DER_NULL_PARAMETERS)) {
			value = "DER NULL (05 00)";
		} else if (observed != null) {
			int shown = Math.min(observed.length, 32);
			String hex = HexFormat.ofDelimiter(" ").withUpperCase().formatHex(observed, 0, shown);
			value = "Present (" + hex + (shown < observed.length ? " …" : "") + ")";
		}
		reporter.publishEntry("Observed CMS signature parameters", value);
	}

	private static String withOid(String name, String oid) {
		return name.isEmpty() ? oid : name + " (" + oid + ")";
	}

	private static void assertEcdsaParametersAbsent(X509Certificate certificate, String message) {
		// RFC 5758 section 3.2: inspect the encoding, since providers can normalize NULL.
		try {
			assertNull(org.bouncycastle.asn1.x509.Certificate.getInstance(certificate.getEncoded())
					.getSignatureAlgorithm().getParameters(), message);
		} catch (java.security.cert.CertificateEncodingException | IllegalArgumentException e) {
			fail("SP800-78.3: certificate signature identifier could not be decoded", e);
		}
	}

	private static String pssDigest(byte[] parameters) {
		assertNotNull(parameters, "SP800-78.3 current: RSA-PSS parameters are required");
		try {
			AlgorithmParameters parsed = AlgorithmParameters.getInstance("RSASSA-PSS");
			parsed.init(parameters);
			PSSParameterSpec spec = parsed.getParameterSpec(PSSParameterSpec.class);
			String hash = spec.getDigestAlgorithm().toUpperCase(Locale.ROOT).replace("-", "");
			assertTrue(hash.equals("SHA256") || hash.equals("SHA384"),
					"SP800-78.3 current: RSA-PSS digest must be SHA-256 or SHA-384");
			assertEquals("MGF1", spec.getMGFAlgorithm(),
					"SP800-78.3 current: RSA-PSS mask generation must use MGF1");
			assertTrue(spec.getMGFParameters() instanceof MGF1ParameterSpec,
					"SP800-78.3 current: RSA-PSS MGF1 digest is missing");
			String mgfHash = ((MGF1ParameterSpec) spec.getMGFParameters())
					.getDigestAlgorithm().toUpperCase(Locale.ROOT).replace("-", "");
			// RFC 4055 sections 2.1 and 3.1 permit an independently selected
			// MGF1 hash; matching the message hash is a recommendation.
			assertTrue(Set.of("SHA1", "SHA224", "SHA256", "SHA384", "SHA512").contains(mgfHash),
					"SP800-78.3 current: RSA-PSS MGF1 digest is not supported by RFC 4055");
			int hashLength = hash.equals("SHA256") ? 32 : 48;
			// FIPS 186-5 section 5.4(g); RFC 4055 section 3.1 fixes the trailer to 1.
			assertTrue(spec.getSaltLength() >= 0 && spec.getSaltLength() <= hashLength,
					"SP800-78.3 current: RSA-PSS salt length must be between zero and the message hash length");
			assertEquals(1, spec.getTrailerField(),
					"SP800-78.3 current: RSA-PSS trailer field must be 1");
			return hash.equals("SHA256") ? "2.16.840.1.101.3.4.2.1" : "2.16.840.1.101.3.4.2.2";
		} catch (Exception e) {
			fail("SP800-78.3 current: malformed RSA-PSS parameters", e);
			return null;
		}
	}

	// methods below are no longer used in conformance test tool and are only retained because they are sometimes useful for
	// testing the atoms themselves
	@SuppressWarnings("unused")
    private static Stream<Arguments> sp800_78_x509TestProvider() {
    	
    	return Stream.of(
                Arguments.of(APDUConstants.X509_CERTIFICATE_FOR_PIV_AUTHENTICATION_OID),
                Arguments.of(APDUConstants.X509_CERTIFICATE_FOR_DIGITAL_SIGNATURE_OID),
                Arguments.of(APDUConstants.X509_CERTIFICATE_FOR_KEY_MANAGEMENT_OID),
                Arguments.of(APDUConstants.X509_CERTIFICATE_FOR_CARD_AUTHENTICATION_OID)
                );

    }
}
