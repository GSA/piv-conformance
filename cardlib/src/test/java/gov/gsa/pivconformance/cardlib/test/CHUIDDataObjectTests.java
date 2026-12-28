package gov.gsa.pivconformance.cardlib.test;

import gov.gsa.pivconformance.cardlib.card.client.APDUConstants;
import gov.gsa.pivconformance.cardlib.card.client.APDUUtils;
import gov.gsa.pivconformance.cardlib.card.client.ArtifactWriter;
import gov.gsa.pivconformance.cardlib.card.client.CardHandle;
import gov.gsa.pivconformance.cardlib.card.client.CardHolderUniqueIdentifier;
import gov.gsa.pivconformance.cardlib.card.client.ChainingAPDUTransmitter;
import gov.gsa.pivconformance.cardlib.card.client.DefaultPIVApplication;
import gov.gsa.pivconformance.cardlib.card.client.MiddlewareStatus;
import gov.gsa.pivconformance.cardlib.card.client.PIVDataObject;
import gov.gsa.pivconformance.cardlib.card.client.PIVDataObjectFactory;
import gov.gsa.pivconformance.cardlib.card.client.RequestAPDUWrapper;
import gov.gsa.pivconformance.cardlib.card.client.SignedPIVDataObject;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestReporter;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import javax.smartcardio.*;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

public class CHUIDDataObjectTests {
    @Test
    void captureReassembledChuidBeforeDecoding() throws Exception {
        String oid = APDUConstants.CARD_HOLDER_UNIQUE_IDENTIFIER_OID;
        Path artifact = Path.of(System.getProperty("cct.data.dir", System.getProperty("user.dir")),
                "piv-artifacts", "CardHolderUniqueIdentifier.dat");
        DefaultPIVApplication application = new DefaultPIVApplication();
        ArtifactWriter.clean();
        try {
            assertEquals(MiddlewareStatus.PIV_CONNECTION_FAILURE, application.pivGetData(
                    responses(new byte[]{0x53, (byte) 0x84, (byte) 0x90, 0}), oid, PIVDataObjectFactory.createDataObjectForOid(oid)));
            assertArrayEquals(new byte[]{0x53, (byte) 0x84}, Files.readAllBytes(artifact));
            ArtifactWriter.clean();
            byte[] invalid = {0x53, 0x02, 0x01, 0x00};
            PIVDataObject object = PIVDataObjectFactory.createDataObjectForOid(oid);
            assertEquals(MiddlewareStatus.PIV_OK, application.pivGetData(
                    responses(new byte[]{0x53, 0x02, 0x61, 0x02}, new byte[]{0x01, 0x00, (byte) 0x90, 0}), oid, object));
            assertArrayEquals(invalid, Files.readAllBytes(artifact));
            assertFalse(object.decode());
            ArtifactWriter.clean();
            assertEquals(MiddlewareStatus.PIV_DATA_OBJECT_NOT_FOUND, application.pivGetData(
                    responses(new byte[]{0x01, 0x6a, (byte) 0x82}), oid, object));
            assertArrayEquals(invalid, Files.readAllBytes(artifact));
            byte[] valid = APDUUtils.getTLV(APDUConstants.DATA, Files.readAllBytes(TestResourceUtils.path(
                    "gov/gsa/pivconformance/cardlib/test/synthetic/chuid.bin")));
            byte[] response = ByteBuffer.allocate(valid.length + 2).put(valid).putShort((short) 0x9000).array();
            object = PIVDataObjectFactory.createDataObjectForOid(oid);
            assertEquals(MiddlewareStatus.PIV_OK, application.pivGetData(responses(response), oid, object));
            assertArrayEquals(valid, Files.readAllBytes(artifact));
            assertTrue(object.decode());
            assertTrue(((SignedPIVDataObject) object).verifySignature());
        } finally {
            ArtifactWriter.clean();
        }
    }

    @Test
    void correctExpectedLengthWithoutChangingTheRequestedObject() {
        String oid = APDUConstants.CARD_HOLDER_UNIQUE_IDENTIFIER_OID;
        CardHandle handle = responses(new byte[]{0x6c, 0x04}, new byte[]{0x53, 0x02, 0x61, 0},
                new byte[]{0x6c, 0x02}, new byte[]{0x01, 0, (byte) 0x90, 0});
        PIVDataObject object = PIVDataObjectFactory.createDataObjectForOid(oid);
        assertEquals(MiddlewareStatus.PIV_OK, new DefaultPIVApplication().pivGetData(handle, oid, object));
        assertArrayEquals(new byte[]{0x53, 0x02, 0x01, 0}, object.getBytes());
    }

    @Test
    void lengthRetryStopsAfterOneCorrectionAndSkipsPinVerification() throws Exception {
        byte[] wrongLength = {0x6c, 0};
        CardHandle handle = responses(wrongLength, wrongLength);
        var reader = new ChainingAPDUTransmitter(handle.getCurrentChannel());
        assertEquals(0x6c00, reader.transmit(new RequestAPDUWrapper(0, 0xcb, 0x3f, 0xff, 1)).getSw());
        for (CommandAPDU command : new CommandAPDU[]{
                new CommandAPDU(0, APDUConstants.VERIFY, 0, 0x80, 1),
                new CommandAPDU(0, 0xcb, 0x3f, 0xff)}) {
            handle = responses(wrongLength);
            reader = new ChainingAPDUTransmitter(handle.getCurrentChannel());
            assertEquals(0x6c00, reader.transmit(new RequestAPDUWrapper(command.getBytes())).getSw());
        }
    }

    private static CardHandle responses(byte[]... replies) {
        CardHandle handle = new CardHandle();
        handle.setCard(new Card() {
            public ATR getATR() { throw new AssertionError(); }
            public String getProtocol() { return "T=1"; }
            public CardChannel getBasicChannel() { return handle.getCurrentChannel(); }
            public CardChannel openLogicalChannel() { throw new AssertionError(); }
            public void beginExclusive() { throw new AssertionError(); }
            public void endExclusive() { throw new AssertionError(); }
            public byte[] transmitControlCommand(int code, byte[] data) { throw new AssertionError(); }
            public void disconnect(boolean reset) { throw new AssertionError(); }
        });
        handle.setCurrentChannel(new CardChannel() {
            private int index;
            private CommandAPDU previous;
            public Card getCard() { return handle.getCard(); }
            public int getChannelNumber() { return 0; }
            public ResponseAPDU transmit(CommandAPDU command) {
                if (index > 0 && new ResponseAPDU(replies[index - 1]).getSW1() == 0x6c) {
                    byte[] corrected = previous.getBytes();
                    corrected[corrected.length - 1] = replies[index - 1][1];
                    assertArrayEquals(corrected, command.getBytes());
                } else if (index > 0) {
                    assertEquals(0xc0, command.getINS());
                } else if (command.getINS() != APDUConstants.VERIFY) {
                    assertEquals(0xcb, command.getINS());
                }
                previous = command;
                return new ResponseAPDU(replies[index++]);
            }
            public int transmit(ByteBuffer command, ByteBuffer response) { throw new AssertionError(); }
            public void close() { throw new AssertionError(); }
        });
        return handle;
    }

    @DisplayName("Test CHUID Data Object parsing")
    @ParameterizedTest(name = "{index} => oid = {0}, file = {1}")
    @MethodSource("dataObjectTestProvider")
    void dataObjectTest(String oid, String file, TestReporter reporter) {
        assertNotNull(oid);
        assertNotNull(file);
        Path filePath = TestResourceUtils.path(file);
        byte[] fileData = null;
        try {
            fileData = Files.readAllBytes(filePath);
        } catch (IOException e) {
            fail(e);
        }
        PIVDataObject o = PIVDataObjectFactory.createDataObjectForOid(oid);
        assertNotNull(o);
        o.setContainerName(APDUConstants.getFileNameForOid(oid));
        reporter.publishEntry(oid, o.getClass().getSimpleName());

        byte[] data = APDUUtils.getTLV(APDUConstants.DATA, fileData);

        o.setOID(oid);
        o.setBytes(data);
        boolean decoded = o.decode();
        assertTrue(decoded);

        assertNotNull(((CardHolderUniqueIdentifier) o).getfASCN());
        assertNotNull(((CardHolderUniqueIdentifier) o).getgUID());
        assertNotNull(((CardHolderUniqueIdentifier) o).getExpirationDate());

        assertNotNull(((SignedPIVDataObject) o).getAsymmetricSignature());

        assertTrue(((SignedPIVDataObject) o).verifySignature(), "Synthetic CHUID signature must verify");
        assertNotNull(((SignedPIVDataObject) o).getSignerCert());

        assertTrue(o.getErrorDetectionCode());
    }

    private static Stream<Arguments> dataObjectTestProvider() {
        return Stream.of(
                Arguments.of(APDUConstants.CARD_HOLDER_UNIQUE_IDENTIFIER_OID, "gov/gsa/pivconformance/cardlib/test/synthetic/chuid.bin")
        );
    }
}
