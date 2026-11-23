/* DigiDoc4J library
 *
 * This software is released under either the GNU Library General Public
 * License (see LICENSE.LGPL).
 *
 * Note that the only valid version of the LGPL license as far as this
 * project is concerned is the original GNU Library General Public License
 * Version 2.1, February 1999
 */

package org.digidoc4j.impl;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.Appender;
import com.github.tomakehurst.wiremock.client.WireMock;
import com.github.tomakehurst.wiremock.core.WireMockConfiguration;
import com.github.tomakehurst.wiremock.junit5.WireMockExtension;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.spi.DSSUtils;
import org.apache.hc.client5.http.classic.methods.HttpGet;
import org.hamcrest.Matcher;
import org.hamcrest.MatcherAssert;
import org.hamcrest.Matchers;
import org.hamcrest.collection.IsIterableContainingInOrder;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayOutputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import java.util.zip.GZIPOutputStream;

import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlEqualTo;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

class SimpleHttpGetDataLoaderTest {

  private static final byte[] MOCK_RESPONSE = new byte[] {0, 1, 2, 3};
  private static final byte[] MOCK_REDIRECT_RESPONSE = "\tRedirect Page\n".getBytes(StandardCharsets.UTF_8);
  private static final byte[] MOCK_REDIRECT_RESPONSE_2 = "\tSome Other Page\n".getBytes(StandardCharsets.UTF_8);

  private static final List<Integer> ALLOWED_REDIRECT_STATUSES = Arrays.asList(
          HttpURLConnection.HTTP_MOVED_PERM, HttpURLConnection.HTTP_MOVED_TEMP, HttpURLConnection.HTTP_SEE_OTHER, 307, 308
  );

  private static final String REQUEST_PATH = "/path";
  private static final String REDIRECT_PATH = "/redirect/target";
  private static final String REDIRECT_PATH_2 = "/another/redirect/location";
  private static final String LOCATION_HEADER = "Location";

  @RegisterExtension
  static WireMockExtension wireMock = WireMockExtension.newInstance()
          .options(WireMockConfiguration.wireMockConfig().dynamicPort())
          .build();

  @RegisterExtension
  static WireMockExtension wireMockHttps = WireMockExtension.newInstance()
          .options(WireMockConfiguration.wireMockConfig().dynamicHttpsPort()
          .keystorePath("src/test/resources/testFiles/keystores/server-localhost.jks")
          .keystorePassword("digidoc4j-password")
          .keyManagerPassword("digidoc4j-password").keystoreType("JKS"))
          .build();

  private Appender<ILoggingEvent> mockedAppender;

  @BeforeEach
  void setUpLoggingEnvironment() {
    Logger logger = (Logger) LoggerFactory.getLogger(SimpleHttpGetDataLoader.class.getName());
    mockedAppender = (Appender<ILoggingEvent>) Mockito.mock(Appender.class);
    logger.addAppender(mockedAppender);
    logger.setLevel(Level.DEBUG);
  }


  @Test
  void requestShouldReturnResponseBytesOnHttp200_NoContentLengthHeader() {
    wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(200).withBody(MOCK_RESPONSE)));
    byte[] response = createDataLoader(0).request(wireMock.url(REQUEST_PATH), true);
    assertResponseForStatus(200, MOCK_RESPONSE, response);
    wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
    assertLogInOrder(
            Matchers.equalTo("Reading response of unspecified size")
    );
  }

  @Test
  void requestShouldReturnResponseBytesOnHttp200_ValidContentLengthHeader() {
    wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(200)
            .withHeader("Content-Length", Integer.toString(MOCK_RESPONSE.length)).withBody(MOCK_RESPONSE)));
    byte[] response = createDataLoader(0).request(wireMock.url(REQUEST_PATH), true);
    assertResponseForStatus(200, MOCK_RESPONSE, response);
    wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
    assertLogInOrder(
            Matchers.equalTo("Reading response of specific size: " + MOCK_RESPONSE.length)
    );
  }

  @Test
  void requestShouldFailToReturnResponseOnHttp200_ContentLengthHeaderTooLarge() {
    wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(200)
            .withHeader("Content-Length", Long.toString(Integer.MAX_VALUE + 1L)).withBody(new byte[1])));
    try {
      createDataLoader(0).request(wireMock.url(REQUEST_PATH), true);
      fail("Should have thrown an exception");
    } catch (Exception ex) {
      assertEquals("Failed to read from '" + wireMock.url(REQUEST_PATH) + "': Unsupported Content-Length: " + (Integer.MAX_VALUE + 1L), ex.getMessage());
    }
    wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
  }

  @Test
  void requestShouldReturnResponseBytesOnHttp200_ContentLengthHeaderAndResponseDeliveredInChunks() {
    byte[] mockResponse = new byte[64 * 1024];
    Arrays.fill(mockResponse, (byte) 7);
    wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(200)
            .withHeader("Content-Length", Integer.toString(mockResponse.length)).withBody(mockResponse)
            .withChunkedDribbleDelay(8, 200)));
    byte[] response = createDataLoader(0).request(wireMock.url(REQUEST_PATH), true);
    assertArrayEquals(mockResponse, response);
    wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
    assertLogInOrder(
            Matchers.equalTo("Reading response of specific size: " + mockResponse.length)
    );
  }

  @Test
  void requestShouldFailWithoutPreallocatingOnHttp200_HugeContentLengthHeader() {
    wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(200)
            .withHeader("Content-Length", Integer.toString(Integer.MAX_VALUE)).withBody(new byte[1])));
    SimpleHttpGetDataLoader dataLoader = createDataLoader(0);
    IllegalStateException exception = assertThrows(IllegalStateException.class,
            () -> dataLoader.request(wireMock.url(REQUEST_PATH), true));
    assertTruncatedResponseFailure(wireMock.url(REQUEST_PATH), exception);
    wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
  }

  @Test
  void requestShouldFailOnHttp200_ContentLengthHeaderLargerThanActualResponse() {
    wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(200)
            .withHeader("Content-Length", "100").withBody(MOCK_RESPONSE)));
    SimpleHttpGetDataLoader dataLoader = createDataLoader(0);
    IllegalStateException exception = assertThrows(IllegalStateException.class,
            () -> dataLoader.request(wireMock.url(REQUEST_PATH), true));
    assertTruncatedResponseFailure(wireMock.url(REQUEST_PATH), exception);
  }

  @Test
  // TODO: Replace with @ParameterizedTest when DD4J is migrated to JUnit 5
  void requestShouldNotRedirectOnHttp3xx_RedirectsNotEnabled() {
    for (int status = 300; status <= 399; ++status) {
      wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(status).withBody(MOCK_REDIRECT_RESPONSE)));
      byte[] response = createDataLoader(0).request(wireMock.url(REQUEST_PATH), true);
      assertResponseForStatus(status, MOCK_REDIRECT_RESPONSE, response);
      wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
      wireMock.resetAll();
    }
  }

  @Test
  // TODO: Replace with @ParameterizedTest when DD4J is migrated to JUnit 5
  void requestShouldNotRedirectOnHttp3xx_NoLocationProvided_RedirectsEnabled() {
    for (int status = 300; status <= 399; ++status) {
      wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(status).withBody(MOCK_REDIRECT_RESPONSE)));
      byte[] response = createDataLoader(1).request(wireMock.url(REQUEST_PATH), true);
      assertResponseForStatus(status, MOCK_REDIRECT_RESPONSE, response);
      wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
      wireMock.resetAll();
    }
  }

  @Test
  // TODO: Replace with @ParameterizedTest when DD4J is migrated to JUnit 5
  void requestShouldNotFollowRedirectOnUnallowedHttp3xx_RedirectsEnabled() {
    for (int status = 300; status <= 399; ++status) {
      if (ALLOWED_REDIRECT_STATUSES.contains(status))
        continue;

      wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(status).withBody(MOCK_REDIRECT_RESPONSE)));
      byte[] response = createDataLoader(1).request(wireMock.url(REQUEST_PATH), true);
      assertResponseForStatus(status, MOCK_REDIRECT_RESPONSE, response);
      wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
      wireMock.resetAll();
    }
  }

  @Test
  // TODO: Replace with @ParameterizedTest when DD4J is migrated to JUnit 5
  void requestShouldFollowRedirectOnAllowedHttp3xx_RedirectsEnabled() {
    for (int status : ALLOWED_REDIRECT_STATUSES) {
      wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(status).withHeader(LOCATION_HEADER, wireMock.url(REDIRECT_PATH))));
      wireMock.stubFor(get(REDIRECT_PATH).willReturn(WireMock.aResponse().withStatus(200).withBody(MOCK_RESPONSE)));
      byte[] response = createDataLoader(1).request(wireMock.url(REQUEST_PATH), true);
      assertResponseForStatus(status, MOCK_RESPONSE, response);
      wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
      wireMock.verify(1, getRequestedFor(urlEqualTo(REDIRECT_PATH)));
      wireMock.resetAll();
    }
  }

  @Test
  // TODO: Replace with @ParameterizedTest when DD4J is migrated to JUnit 5
  void requestShouldFollowMultipleRedirectsOnAllowedHttp3xx_RedirectsEnabled() {
    for (int status : ALLOWED_REDIRECT_STATUSES) {
      wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(status).withHeader(LOCATION_HEADER, wireMock.url(REDIRECT_PATH))));
      wireMock.stubFor(get(REDIRECT_PATH).willReturn(WireMock.aResponse().withStatus(status).withHeader(LOCATION_HEADER, wireMock.url(REDIRECT_PATH_2))));
      wireMock.stubFor(get(REDIRECT_PATH_2).willReturn(WireMock.aResponse().withStatus(200).withBody(MOCK_RESPONSE)));
      byte[] response = createDataLoader(2).request(wireMock.url(REQUEST_PATH), true);
      assertResponseForStatus(status, MOCK_RESPONSE, response);
      wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
      wireMock.verify(1, getRequestedFor(urlEqualTo(REDIRECT_PATH)));
      wireMock.verify(1, getRequestedFor(urlEqualTo(REDIRECT_PATH_2)));
      wireMock.resetAll();
    }
  }

  @Test
  // TODO: Replace with @ParameterizedTest when DD4J is migrated to JUnit 5
  void requestShouldFollowLimitedAmountOfRedirectsOnAllowedHttp3xx_RedirectsEnabled() {
    for (int status : ALLOWED_REDIRECT_STATUSES) {
      wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(status)
              .withHeader(LOCATION_HEADER, wireMock.url(REDIRECT_PATH)).withBody(MOCK_REDIRECT_RESPONSE)));
      wireMock.stubFor(get(REDIRECT_PATH).willReturn(WireMock.aResponse().withStatus(status)
              .withHeader(LOCATION_HEADER, wireMock.url(REDIRECT_PATH_2)).withBody(MOCK_REDIRECT_RESPONSE_2)));
      byte[] response = createDataLoader(1).request(wireMock.url(REQUEST_PATH), true);
      assertResponseForStatus(status, MOCK_REDIRECT_RESPONSE_2, response);
      wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
      wireMock.verify(1, getRequestedFor(urlEqualTo(REDIRECT_PATH)));
      wireMock.verify(0, getRequestedFor(urlEqualTo(REDIRECT_PATH_2)));
      wireMock.resetAll();
    }
  }

  @Test
  // TODO: Replace with @ParameterizedTest when DD4J is migrated to JUnit 5
  void requestShouldFollowRedirectOnAllowedHttp3xx_RelativeLocation_RedirectsEnabled() {
    for (int status : ALLOWED_REDIRECT_STATUSES) {
      wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(status).withHeader(LOCATION_HEADER, REDIRECT_PATH)));
      wireMock.stubFor(get(REDIRECT_PATH).willReturn(WireMock.aResponse().withStatus(200).withBody(MOCK_RESPONSE)));
      byte[] response = createDataLoader(1).request(wireMock.url(REQUEST_PATH), true);
      assertResponseForStatus(status, MOCK_RESPONSE, response);
      wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
      wireMock.verify(1, getRequestedFor(urlEqualTo(REDIRECT_PATH)));
      wireMock.resetAll();
    }
  }

  /**
   * This test only works when run separately from the rest of the test classes.
   * The SSL truststore for HttpsURLConnection seems to be configurable only once during a JVM run, but this test
   * requires a different SSL truststore than the rest of the tests that use {@link SimpleHttpGetDataLoader}.
   */
  @Test
  @Disabled("TODO: find a way to run this test together with the rest of the test suite")
  // TODO: Replace with @ParameterizedTest when DD4J is migrated to JUnit 5
  void requestShouldFollowHttpToHttpsRedirectOnAllowedHttp3xx_RedirectsEnabled() {
    System.setProperty("javax.net.ssl.trustStore", "src/test/resources/testFiles/truststores/client-localhost.jks");
    System.setProperty("javax.net.ssl.trustStorePassword", "digidoc4j-password");
    System.setProperty("javax.net.ssl.trustStoreType", "JKS");
    for (int status : ALLOWED_REDIRECT_STATUSES) {
      wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(status).withHeader(LOCATION_HEADER, wireMockHttps.url(REDIRECT_PATH))));
      wireMockHttps.stubFor(get(REDIRECT_PATH).willReturn(WireMock.aResponse().withStatus(200).withBody(MOCK_RESPONSE)));
      byte[] response = createDataLoader(1).request(wireMock.url(REQUEST_PATH), true);
      assertResponseForStatus(status, MOCK_RESPONSE, response);
      wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
      wireMock.verify(0, getRequestedFor(urlEqualTo(REDIRECT_PATH)));
      wireMock.resetAll();
      wireMockHttps.verify(1, getRequestedFor(urlEqualTo(REDIRECT_PATH)));
      wireMockHttps.resetAll();
    }
  }

  /**
   * This test only works when run separately from the rest of the test classes.
   * The SSL truststore for HttpsURLConnection seems to be configurable only once during a JVM run, but this test
   * requires a different SSL truststore than the rest of the tests that use {@link SimpleHttpGetDataLoader}.
   */
  @Test
  @Disabled("TODO: find a way to run this test together with the rest of the test suite")
  // TODO: Replace with @ParameterizedTest when DD4J is migrated to JUnit 5
  void requestShouldFollowHttpsToHttpRedirectOnAllowedHttp3xx_RedirectsEnabled() {
    System.setProperty("javax.net.ssl.trustStore", "src/test/resources/testFiles/truststores/client-localhost.jks");
    System.setProperty("javax.net.ssl.trustStorePassword", "digidoc4j-password");
    System.setProperty("javax.net.ssl.trustStoreType", "JKS");
    for (int status : ALLOWED_REDIRECT_STATUSES) {
      wireMockHttps.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(status).withHeader(LOCATION_HEADER, wireMock.url(REDIRECT_PATH))));
      wireMock.stubFor(get(REDIRECT_PATH).willReturn(WireMock.aResponse().withStatus(200).withBody(MOCK_RESPONSE)));
      byte[] response = createDataLoader(1).request(wireMockHttps.url(REQUEST_PATH), true);
      assertResponseForStatus(status, MOCK_RESPONSE, response);
      wireMockHttps.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
      wireMockHttps.verify(0, getRequestedFor(urlEqualTo(REDIRECT_PATH)));
      wireMockHttps.resetAll();
      wireMock.verify(1, getRequestedFor(urlEqualTo(REDIRECT_PATH)));
      wireMock.resetAll();
    }
  }

  /**
   * This test is meant to cover the protocol change from HTTP to HTTPS by assuming that the requested URL requests at
   * least one redirect, one of which is from HTTP to HTTPS, and returns a valid certificate with CN:
   * {@code EE Certification Centre Root CA}
   */
  @Test
  void requestShouldFollowRedirectsOfValidCertificate() {
    byte[] response = createDataLoader(3).request("http://www.sk.ee/certs/EE_Certification_Centre_Root_CA.der.crt", true);
    CertificateToken loadedCertificate = DSSUtils.loadCertificate(response);
    assertTrue(
            loadedCertificate.getSubject().getPrincipal().getName().contains("CN=EE Certification Centre Root CA"),
            "Certificate subject principal should contain 'CN=EE Certification Centre Root CA'"
    );
    assertLogInOrder(
            Matchers.matchesPattern("Received HTTP 3[0-9]{2} from 'http://www.sk.ee/certs/EE_Certification_Centre_Root_CA.der.crt', redirecting to 'https://www.sk.ee/certs/EE_Certification_Centre_Root_CA.der.crt'"),
            Matchers.matchesPattern("Received HTTP 3[0-9]{2} from 'https://www.sk.ee/certs/EE_Certification_Centre_Root_CA.der.crt', redirecting to 'https://www.sk.ee/upload/files/EE_Certification_Centre_Root_CA.der.crt'"),
            Matchers.matchesPattern("Reading response of specific size: [0-9]+")
    );
  }

  @Test
  // TODO: Replace with @ParameterizedTest when DD4J is migrated to JUnit 5
  void requestShouldNotFollowRedirectOnAllowedHttp3xx_UnsupportedProtocol_RedirectsEnabled() {
    for (int status : ALLOWED_REDIRECT_STATUSES) {
      wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(status).withHeader(LOCATION_HEADER, "ftp://host:1234/path")));
      try {
        createDataLoader(1).request(wireMock.url(REQUEST_PATH), true);
        fail("Should have thrown an exception!");
      } catch (Exception ex) {
        assertEquals("Unsupported protocol: ftp", ex.getMessage());
      }
      wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
      wireMock.resetAll();
    }
  }

  @Test
  void requestShouldFailOn404() {
    wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(404)));
    try {
      createDataLoader(1).request(wireMock.url(REQUEST_PATH), true);
      fail("Should have thrown an exception!");
    } catch (Exception ex) {
      assertInstanceOf(FileNotFoundException.class, ex.getCause());
      assertEquals(wireMock.url(REQUEST_PATH), ex.getCause().getMessage());
    }
    wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
  }

  @Test
  void requestShouldFailOn410() {
    wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(410)));
    try {
      createDataLoader(1).request(wireMock.url(REQUEST_PATH), true);
      fail("Should have thrown an exception!");
    } catch (Exception ex) {
      assertInstanceOf(FileNotFoundException.class, ex.getCause());
      assertEquals(wireMock.url(REQUEST_PATH), ex.getCause().getMessage());
    }
    wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
  }

  @Test
  // TODO: Replace with @ParameterizedTest when DD4J is migrated to JUnit 5
  void requestShouldFailOnClientError() {
    for (int status = 400; status <= 499; ++status) {
      if (Arrays.asList(404, 410).contains(status))
        continue;

      wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(status)));
      try {
        createDataLoader(1).request(wireMock.url(REQUEST_PATH), true);
        fail("Should have thrown an exception!");
      } catch (Exception ex) {
        assertEquals(String.format("Failed to read from '%s': Server returned HTTP response code: %d for URL: %s",
                wireMock.url(REQUEST_PATH), status, wireMock.url(REQUEST_PATH)),
                ex.getMessage());
      }
      wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
      wireMock.resetAll();
    }
  }

  @Test
  // TODO: Replace with @ParameterizedTest when DD4J is migrated to JUnit 5
  void requestShouldFailOnServerError() {
    for (int status = 500; status <= 599; ++status) {
      wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(status)));
      try {
        createDataLoader(1).request(wireMock.url(REQUEST_PATH), true);
        fail("Should have thrown an exception!");
      } catch (Exception ex) {
        assertEquals(String.format("Failed to read from '%s': Server returned HTTP response code: %d for URL: %s",
                wireMock.url(REQUEST_PATH), status, wireMock.url(REQUEST_PATH)),
                ex.getMessage());
      }
      wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
      wireMock.resetAll();
    }
  }

  @Test
  void requestShouldFailWhenReadTimeoutIsReached() {
    wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(200).withFixedDelay(1500)));
    SimpleHttpGetDataLoader dataLoader = createDataLoader(0);
    dataLoader.setConnectTimeout(1000);
    dataLoader.setReadTimeout(1000);
    try {
      dataLoader.request(wireMock.url(REQUEST_PATH), true);
      fail("Should have thrown an exception!");
    } catch (Exception ex) {
      assertEquals("Failed to read from '" + wireMock.url(REQUEST_PATH) + "': Read timed out", ex.getMessage());
    }
    wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
  }

  @Test
  void requestShouldReuseConnection_SubsequentRequestsOfDifferentDataLoaderInstances() throws Exception {
    // The server accepts a single connection only, so the second request succeeds only if the connection is reused
    try (ServerSocket serverSocket = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
      String url = startServer(serverSocket, socket -> sendResponses(socket,
              "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nABCD"));
      for (int i = 0; i < 2; ++i) {
        byte[] response = createDataLoader(0).request(url, true);
        assertArrayEquals("ABCD".getBytes(StandardCharsets.US_ASCII), response);
      }
    }
  }

  @Test
  void requestShouldCloseIdleConnection_NoSubsequentRequests() throws Exception {
    try (ServerSocket serverSocket = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
      CountDownLatch connectionClosedByClient = new CountDownLatch(1);
      String url = startServer(serverSocket, socket -> {
        sendResponse(socket, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nABCD");
        connectionClosedByClient.countDown();
      });
      byte[] response = createDataLoader(0).request(url, true);
      assertArrayEquals("ABCD".getBytes(StandardCharsets.US_ASCII), response);
      assertTrue(connectionClosedByClient.await(15, TimeUnit.SECONDS), "Idle connection was not closed");
    }
  }

  @Test
  void requestShouldReturnResponseBytesOnHttp200_ChunkedResponseWithExtensionsAndTrailers() throws Exception {
    try (ServerSocket serverSocket = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
      String url = startServer(serverSocket, socket -> sendResponse(socket,
              "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2;ext=1\r\nAB\r\n2\r\nCD\r\n0\r\nX-Trailer: a\r\n\r\n"));
      byte[] response = createDataLoader(0).request(url, true);
      assertArrayEquals("ABCD".getBytes(StandardCharsets.US_ASCII), response);
    }
  }

  @Test
  void requestShouldReturnCompressedResponseBytesAsReceived() throws IOException {
    ByteArrayOutputStream gzipped = new ByteArrayOutputStream();
    try (GZIPOutputStream gzip = new GZIPOutputStream(gzipped)) {
      gzip.write(MOCK_RESPONSE);
    }
    wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(200)
            .withHeader("Content-Encoding", "gzip").withBody(gzipped.toByteArray())));
    byte[] response = createDataLoader(0).request(wireMock.url(REQUEST_PATH), true);
    assertArrayEquals(gzipped.toByteArray(), response);
    wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)).withoutHeader("Accept-Encoding"));
  }

  @Test
  void requestShouldSendPercentEncodedPathAndQueryAsIs() {
    String path = "/certs/My%20CA.crt?x=%41";
    wireMock.stubFor(get(urlEqualTo(path)).willReturn(WireMock.aResponse().withStatus(200).withBody(MOCK_RESPONSE)));
    byte[] response = createDataLoader(0).request(wireMock.url(path), true);
    assertArrayEquals(MOCK_RESPONSE, response);
    wireMock.verify(1, getRequestedFor(urlEqualTo(path)));
  }

  @Test
  void toRequestUriShouldQuoteOnlyIllegalCharacters() throws Exception {
    URI uri = SimpleHttpGetDataLoader.toRequestUri(new URL("http://ca.example:8080/a b/%41%zz/\u00F5?q=[1]&r=%2F#frag"));
    assertEquals("http://ca.example:8080/a%20b/%41%25zz/%C3%B5?q=%5B1%5D&r=%2F", uri.toString());
  }

  @Test
  void toRequestUriShouldAcceptHostNameWithUnderscore() throws Exception {
    HttpGet request = new HttpGet(SimpleHttpGetDataLoader.toRequestUri(new URL("http://my_host.example.com/ca.crt")));
    assertEquals("my_host.example.com", request.getAuthority().getHostName());
    assertEquals("/ca.crt", request.getRequestUri());
  }

  @Test
  void requestShouldIncludeSpecificUserAgentHeaderIfSpecified() {
    wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.ok()));
    SimpleHttpGetDataLoader dataLoader = new SimpleHttpGetDataLoader();
    dataLoader.setUserAgent("test-user-agent-string");
    dataLoader.request(wireMock.url(REQUEST_PATH), true);
    wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH))
            .withHeader("User-Agent", equalTo("test-user-agent-string")));
  }

  /**
   * Serves a single connection in a background thread.
   * @return the URL of the server
   */
  private static String startServer(ServerSocket serverSocket, Consumer<Socket> connectionHandler) {
    Thread server = new Thread(() -> {
      try (Socket socket = serverSocket.accept()) {
        connectionHandler.accept(socket);
      } catch (IOException e) {
        // The client has aborted the request
      }
    });
    server.setDaemon(true);
    server.start();
    return "http://127.0.0.1:" + serverSocket.getLocalPort() + REQUEST_PATH;
  }

  /**
   * Sends the response after reading the request, and keeps the connection open until the client closes it, so that
   * closing the connection never discards an unread request and resets the connection.
   */
  private static void sendResponse(Socket socket, String response) {
    try {
      readRequestHeaders(socket);
      socket.getOutputStream().write(response.getBytes(StandardCharsets.US_ASCII));
      socket.getOutputStream().flush();
      while (socket.getInputStream().read() >= 0) {
        // Wait for the client to close the connection
      }
    } catch (IOException e) {
      // The client has aborted the request
    }
  }

  /**
   * Sends the same response to every request received over the connection, until the client closes it.
   */
  private static void sendResponses(Socket socket, String response) {
    try {
      while (readRequestHeaders(socket)) {
        socket.getOutputStream().write(response.getBytes(StandardCharsets.US_ASCII));
        socket.getOutputStream().flush();
      }
    } catch (IOException e) {
      // The client has aborted the request
    }
  }

  /**
   * @return {@code true} if the request headers were read, {@code false} if the client closed the connection
   */
  private static boolean readRequestHeaders(Socket socket) throws IOException {
    InputStream in = socket.getInputStream();
    int matched = 0;
    for (int b; matched < 4 && (b = in.read()) >= 0; ) {
      matched = (b == "\r\n\r\n".charAt(matched)) ? matched + 1 : (b == '\r' ? 1 : 0);
    }
    return matched == 4;
  }

  private void assertLogInOrder(Matcher... matchers) {
    ArgumentCaptor<ILoggingEvent> argumentCaptor = ArgumentCaptor.forClass(ILoggingEvent.class);
    Mockito.verify(mockedAppender, Mockito.times(matchers.length)).doAppend(argumentCaptor.capture());
    List listOfMessages = argumentCaptor.getAllValues().stream().map(ILoggingEvent::getFormattedMessage).collect(Collectors.toList());
    MatcherAssert.assertThat(listOfMessages, IsIterableContainingInOrder.contains(matchers));
  }

  /**
   * A response shorter than its Content-Length must fail promptly with an I/O error rather than wait for the read
   * timeout.
   */
  private static void assertTruncatedResponseFailure(String url, IllegalStateException exception) {
    MatcherAssert.assertThat(exception.getMessage(), Matchers.startsWith("Failed to read from '" + url + "': "));
    assertInstanceOf(IOException.class, exception.getCause());
    MatcherAssert.assertThat("Request should not wait for the read timeout", exception.getCause(),
            Matchers.not(Matchers.instanceOf(java.net.SocketTimeoutException.class)));
  }

  private static SimpleHttpGetDataLoader createDataLoader(int followRedirects) {
    SimpleHttpGetDataLoader dataLoader = new SimpleHttpGetDataLoader();
    dataLoader.setFollowRedirects(followRedirects);
    return dataLoader;
  }

  private static void assertResponseForStatus(int status, byte[] expectedResponse, byte[] receivedResponse) {
    if (status == HttpURLConnection.HTTP_NOT_MODIFIED) { // 304 returns no body
      assertArrayEquals(new byte[0], receivedResponse);
    } else {
      assertArrayEquals(expectedResponse, receivedResponse);
    }
  }

}
