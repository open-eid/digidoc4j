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
import org.apache.commons.lang3.StringUtils;
import org.apache.hc.client5.http.DnsResolver;
import org.apache.hc.client5.http.SystemDefaultDnsResolver;
import org.apache.hc.client5.http.classic.methods.HttpGet;
import org.hamcrest.Matcher;
import org.hamcrest.MatcherAssert;
import org.hamcrest.Matchers;
import org.hamcrest.collection.IsIterableContainingInOrder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;
import org.slf4j.LoggerFactory;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.io.ByteArrayOutputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.URL;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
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
import static org.junit.jupiter.api.Assertions.assertFalse;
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

  @AfterEach
  void restoreDelegateDnsResolver() {
    SimpleHttpGetDataLoader.delegateDnsResolver = SystemDefaultDnsResolver.INSTANCE;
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
  void requestShouldReportMaxInputSizeExceededOnHttp200_ContentLengthHeaderTooLargeAndMaxInputSizeSet() {
    wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(200)
            .withHeader("Content-Length", Long.toString(Integer.MAX_VALUE + 1L)).withBody(new byte[1])));
    SimpleHttpGetDataLoader dataLoader = createDataLoader(0);
    dataLoader.setMaxInputSize(1024);
    IllegalStateException exception = assertThrows(IllegalStateException.class,
            () -> dataLoader.request(wireMock.url(REQUEST_PATH), true));
    assertEquals("Failed to read from '" + wireMock.url(REQUEST_PATH)
            + "': Response size exceeds the maximum allowed input size of 1024 bytes", exception.getMessage());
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
  void requestShouldReturnResponseBytesOnHttp200_NoContentLengthHeaderAndResponseSizeEqualToMaxInputSize() {
    wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(200).withBody(MOCK_RESPONSE)));
    SimpleHttpGetDataLoader dataLoader = createDataLoader(0);
    dataLoader.setMaxInputSize(MOCK_RESPONSE.length);
    byte[] response = dataLoader.request(wireMock.url(REQUEST_PATH), true);
    assertArrayEquals(MOCK_RESPONSE, response);
    wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
  }

  @Test
  void requestShouldReturnResponseBytesOnHttp200_ContentLengthHeaderEqualToMaxInputSize() {
    wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(200)
            .withHeader("Content-Length", Integer.toString(MOCK_RESPONSE.length)).withBody(MOCK_RESPONSE)));
    SimpleHttpGetDataLoader dataLoader = createDataLoader(0);
    dataLoader.setMaxInputSize(MOCK_RESPONSE.length);
    byte[] response = dataLoader.request(wireMock.url(REQUEST_PATH), true);
    assertArrayEquals(MOCK_RESPONSE, response);
    wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
  }

  @Test
  void requestShouldFailToReturnResponseOnHttp200_NoContentLengthHeaderAndResponseLargerThanMaxInputSize() {
    wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(200).withBody(MOCK_RESPONSE)));
    SimpleHttpGetDataLoader dataLoader = createDataLoader(0);
    dataLoader.setMaxInputSize(MOCK_RESPONSE.length - 1);
    try {
      dataLoader.request(wireMock.url(REQUEST_PATH), true);
      fail("Should have thrown an exception");
    } catch (Exception ex) {
      assertEquals("Failed to read from '" + wireMock.url(REQUEST_PATH) + "': Response size exceeds the maximum allowed input size of "
              + (MOCK_RESPONSE.length - 1) + " bytes", ex.getMessage());
    }
    wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
  }

  @Test
  void requestShouldFailWithoutPreallocatingOnHttp200_HugeContentLengthHeaderAndMaxInputSizeUnlimited() {
    wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(200)
            .withHeader("Content-Length", Integer.toString(Integer.MAX_VALUE)).withBody(new byte[1])));
    SimpleHttpGetDataLoader dataLoader = createDataLoader(0);
    dataLoader.setMaxInputSize(0);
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
    dataLoader.setMaxInputSize(1024);
    IllegalStateException exception = assertThrows(IllegalStateException.class,
            () -> dataLoader.request(wireMock.url(REQUEST_PATH), true));
    assertTruncatedResponseFailure(wireMock.url(REQUEST_PATH), exception);
  }

  @Test
  void requestShouldFailToReturnResponseOnRedirectedHttp200_ResponseLargerThanMaxInputSize() {
    wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(302)
            .withHeader(LOCATION_HEADER, REDIRECT_PATH)));
    wireMock.stubFor(get(REDIRECT_PATH).willReturn(WireMock.aResponse().withStatus(200).withBody(MOCK_RESPONSE)));
    SimpleHttpGetDataLoader dataLoader = createDataLoader(1);
    dataLoader.setMaxInputSize(MOCK_RESPONSE.length - 1);
    IllegalStateException exception = assertThrows(IllegalStateException.class,
            () -> dataLoader.request(wireMock.url(REQUEST_PATH), true));
    assertEquals("Failed to read from '" + wireMock.url(REQUEST_PATH) + "': Response size exceeds the maximum allowed input size of "
            + (MOCK_RESPONSE.length - 1) + " bytes", exception.getMessage());
    wireMock.verify(1, getRequestedFor(urlEqualTo(REDIRECT_PATH)));
  }

  @Test
  void requestShouldFailToReturnResponseOnHttp200_ContentLengthHeaderLargerThanMaxInputSize() {
    wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(200)
            .withHeader("Content-Length", Integer.toString(MOCK_RESPONSE.length)).withBody(MOCK_RESPONSE)));
    SimpleHttpGetDataLoader dataLoader = createDataLoader(0);
    dataLoader.setMaxInputSize(MOCK_RESPONSE.length - 1);
    try {
      dataLoader.request(wireMock.url(REQUEST_PATH), true);
      fail("Should have thrown an exception");
    } catch (Exception ex) {
      assertEquals("Failed to read from '" + wireMock.url(REQUEST_PATH) + "': Response size exceeds the maximum allowed input size of "
              + (MOCK_RESPONSE.length - 1) + " bytes", ex.getMessage());
    }
    wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
  }

  @Test
  void setMaxInputSizeShouldFailOnNegativeValue() {
    SimpleHttpGetDataLoader dataLoader = createDataLoader(0);
    IllegalArgumentException exception = assertThrows(IllegalArgumentException.class,
            () -> dataLoader.setMaxInputSize(-1));
    assertEquals("Max input size must not be negative: -1", exception.getMessage());
    assertEquals(0, dataLoader.getMaxInputSize());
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
  void requestShouldFailWhenTotalTimeoutIsReached_ResponseBodyDeliveredSlowly() {
    // Each chunk arrives well within the read timeout, so only the total timeout can abort the request
    wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(200).withBody(new byte[100])
            .withChunkedDribbleDelay(10, 3000)));
    SimpleHttpGetDataLoader dataLoader = createDataLoader(0);
    dataLoader.setReadTimeout(1000);
    dataLoader.setTotalTimeout(1000);
    IllegalStateException exception = assertThrows(IllegalStateException.class,
            () -> dataLoader.request(wireMock.url(REQUEST_PATH), true));
    assertEquals("Failed to read from '" + wireMock.url(REQUEST_PATH) + "': Total timeout of 1000 ms exceeded",
            exception.getMessage());
    wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
  }

  @Test
  void requestShouldFailWhenTotalTimeoutIsReached_TimeSpentOnRedirectsCounts() {
    for (int i = 0; i < 3; ++i) {
      wireMock.stubFor(get(REQUEST_PATH + i).willReturn(WireMock.aResponse().withStatus(302)
              .withHeader(LOCATION_HEADER, REQUEST_PATH + (i + 1)).withFixedDelay(400)));
    }
    wireMock.stubFor(get(REQUEST_PATH + 3).willReturn(WireMock.aResponse().withStatus(200).withBody(MOCK_RESPONSE)));
    SimpleHttpGetDataLoader dataLoader = createDataLoader(3);
    dataLoader.setReadTimeout(1000);
    dataLoader.setTotalTimeout(1000);
    IllegalStateException exception = assertThrows(IllegalStateException.class,
            () -> dataLoader.request(wireMock.url(REQUEST_PATH + 0), true));
    assertEquals("Failed to read from '" + wireMock.url(REQUEST_PATH + 0) + "': Total timeout of 1000 ms exceeded",
            exception.getMessage());
  }

  @Test
  void totalTimeoutCancellerShouldRefuseNewRequestAfterTimeout_TimeoutBetweenRedirects() {
    // The timeout cancels the request in progress; the next request (e.g. a redirect) must then not be started at all
    SimpleHttpGetDataLoader.TotalTimeoutCanceller canceller = new SimpleHttpGetDataLoader.TotalTimeoutCanceller();
    HttpGet previousRequest = new HttpGet(wireMock.url(REQUEST_PATH));
    HttpGet nextRequest = new HttpGet(wireMock.url(REDIRECT_PATH));
    assertTrue(canceller.setCurrentRequest(previousRequest));

    canceller.run();

    assertTrue(canceller.isTimedOut());
    assertTrue(previousRequest.isCancelled());
    assertFalse(canceller.setCurrentRequest(nextRequest));
    assertFalse(nextRequest.isCancelled());
  }

  @Test
  void requestShouldReturnResponseBytesWhenTotalTimeoutIsNotReached() {
    byte[] mockResponse = new byte[100];
    Arrays.fill(mockResponse, (byte) 3);
    wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(200).withBody(mockResponse)
            .withChunkedDribbleDelay(3, 600)));
    SimpleHttpGetDataLoader dataLoader = createDataLoader(0);
    dataLoader.setReadTimeout(1000);
    dataLoader.setTotalTimeout(3000);
    byte[] response = dataLoader.request(wireMock.url(REQUEST_PATH), true);
    assertArrayEquals(mockResponse, response);
    wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
  }

  @Test
  void requestShouldTryNextAddressWhenConnectingFails() throws Exception {
    wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(200).withBody(MOCK_RESPONSE)));
    // Nothing answers at the first address, and the server is reachable only at the second address of the same family
    mockDelegateDnsResolver(ipv4Address(1), InetAddress.getByName("127.0.0.1"));
    SimpleHttpGetDataLoader dataLoader = createDataLoader(0);
    dataLoader.setConnectTimeout(500);

    byte[] response = dataLoader.request("http://aia.test:" + wireMock.getPort() + REQUEST_PATH, true);

    assertArrayEquals(MOCK_RESPONSE, response);
    wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
  }

  @Test
  void requestShouldStartFromFirstAddressAfterRedirect() throws Exception {
    // The host names are not used by other tests, so no pooled connection is reused and both host names are resolved
    String redirectingHost = "redirecting.aia.test";
    String redirectedHost = "redirected.aia.test";
    wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(HttpURLConnection.HTTP_MOVED_TEMP)
            .withHeader(LOCATION_HEADER, "http://" + redirectedHost + ":" + wireMock.getPort() + REDIRECT_PATH)));
    wireMock.stubFor(get(REDIRECT_PATH).willReturn(WireMock.aResponse().withStatus(200).withBody(MOCK_RESPONSE)));
    // The server is reachable only at the second address of the first host and at the first address of the second host
    DnsResolver delegateDnsResolver = Mockito.mock(DnsResolver.class);
    Mockito.doReturn(new InetAddress[]{ipv4Address(1), InetAddress.getByName("127.0.0.1")})
            .when(delegateDnsResolver).resolve(redirectingHost);
    Mockito.doReturn(new InetAddress[]{InetAddress.getByName("127.0.0.1"), ipv4Address(1)})
            .when(delegateDnsResolver).resolve(redirectedHost);
    SimpleHttpGetDataLoader.delegateDnsResolver = delegateDnsResolver;
    SimpleHttpGetDataLoader dataLoader = createDataLoader(1);
    dataLoader.setConnectTimeout(500);

    byte[] response = dataLoader.request("http://" + redirectingHost + ":" + wireMock.getPort() + REQUEST_PATH, true);

    assertArrayEquals(MOCK_RESPONSE, response);
    wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
    wireMock.verify(1, getRequestedFor(urlEqualTo(REDIRECT_PATH)));
  }

  @Test
  void requestShouldResolveHostNameWithSingleAddressDnsResolver() throws Exception {
    wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(200).withBody(MOCK_RESPONSE)));
    DnsResolver delegateDnsResolver = Mockito.mock(DnsResolver.class);
    Mockito.doReturn(new InetAddress[]{InetAddress.getLoopbackAddress()}).when(delegateDnsResolver).resolve("aia.test");
    SimpleHttpGetDataLoader.delegateDnsResolver = delegateDnsResolver;
    SimpleHttpGetDataLoader dataLoader = createDataLoader(0);

    byte[] response = dataLoader.request("http://aia.test:" + wireMock.getPort() + REQUEST_PATH, true);

    assertArrayEquals(MOCK_RESPONSE, response);
    Mockito.verify(delegateDnsResolver).resolve("aia.test");
  }

  @Test
  void requestShouldNotConnectWhenTotalTimeoutIsReachedWhileResolvingHostName() throws Exception {
    try (ServerSocket serverSocket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress())) {
      DnsResolver delegateDnsResolver = Mockito.mock(DnsResolver.class);
      Mockito.doAnswer(invocation -> {
        Thread.sleep(1000);
        return new InetAddress[]{InetAddress.getLoopbackAddress()};
      }).when(delegateDnsResolver).resolve("aia.test");
      SimpleHttpGetDataLoader.delegateDnsResolver = delegateDnsResolver;
      SimpleHttpGetDataLoader dataLoader = createDataLoader(0);
      dataLoader.setTotalTimeout(300);
      String url = "http://aia.test:" + serverSocket.getLocalPort() + REQUEST_PATH;

      IllegalStateException exception = assertThrows(IllegalStateException.class, () -> dataLoader.request(url, true));

      assertEquals("Failed to read from '" + url + "': Total timeout of 300 ms exceeded", exception.getMessage());
      ArgumentCaptor<ILoggingEvent> logEvents = ArgumentCaptor.forClass(ILoggingEvent.class);
      Mockito.verify(mockedAppender, Mockito.atLeastOnce()).doAppend(logEvents.capture());
      assertTrue(logEvents.getAllValues().stream().anyMatch(event -> event.getLevel() == Level.WARN
              && event.getFormattedMessage().startsWith("Resolving host name 'aia.test' took ")),
              "Should log that the total timeout was exceeded while resolving the host name");
      // A connection made after resolving the host name would be waiting in the backlog of the server socket
      serverSocket.setSoTimeout(500);
      assertThrows(SocketTimeoutException.class, serverSocket::accept);
    }
  }

  @Test
  void requestShouldNotTryNextAddressWhenTotalTimeoutIsReached() throws Exception {
    // Both addresses lead to the same server, which accepts the connection but never answers the TLS handshake
    try (ServerSocket serverSocket = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))) {
      Thread server = new Thread(() -> acceptAndStaySilent(serverSocket));
      server.setDaemon(true);
      server.start();
      mockDelegateDnsResolver(InetAddress.getByName("127.0.0.1"), InetAddress.getByName("127.0.0.1"));
      SimpleHttpGetDataLoader dataLoader = createDataLoader(0);
      dataLoader.setConnectTimeout(10000);
      dataLoader.setReadTimeout(10000);
      dataLoader.setTotalTimeout(500);
      String url = "https://aia.test:" + serverSocket.getLocalPort() + REQUEST_PATH;

      IllegalStateException exception = assertThrows(IllegalStateException.class, () -> dataLoader.request(url, true));

      assertEquals("Failed to read from '" + url + "': Total timeout of 500 ms exceeded", exception.getMessage());
      // The server thread ends when the first connection is closed; a connection to the second address would be
      // waiting in the backlog of the server socket
      server.join(5000);
      assertFalse(server.isAlive());
      serverSocket.setSoTimeout(500);
      assertThrows(SocketTimeoutException.class, serverSocket::accept);
    }
  }

  @Test
  void requestShouldTryNextAddressWhenTlsHandshakeFails() throws Exception {
    // Both addresses lead to the same server, which answers the first TLS handshake with something other than TLS and
    // never answers the second one
    try (ServerSocket serverSocket = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))) {
      CountDownLatch secondConnectionAccepted = new CountDownLatch(1);
      Thread server = new Thread(() -> {
        try (Socket socket = serverSocket.accept()) {
          socket.getInputStream().read(new byte[1024]);
          socket.getOutputStream().write("HTTP/1.1 400 Bad Request\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
          socket.getOutputStream().flush();
          while (socket.getInputStream().read() >= 0) {
            // Wait for the client to close the connection
          }
        } catch (IOException e) {
          // The client has closed the connection
        }
        try (Socket ignored = serverSocket.accept()) {
          secondConnectionAccepted.countDown();
        } catch (IOException e) {
          // The server socket has been closed
        }
      });
      server.setDaemon(true);
      server.start();
      mockDelegateDnsResolver(InetAddress.getByName("127.0.0.1"), InetAddress.getByName("127.0.0.1"));
      SimpleHttpGetDataLoader dataLoader = createDataLoader(0);
      dataLoader.setConnectTimeout(10000);
      dataLoader.setReadTimeout(10000);
      dataLoader.setTotalTimeout(1000);
      String url = "https://aia.test:" + serverSocket.getLocalPort() + REQUEST_PATH;

      assertThrows(IllegalStateException.class, () -> dataLoader.request(url, true));

      assertTrue(secondConnectionAccepted.await(5, TimeUnit.SECONDS), "Second address should be connected to");
    }
  }

  @Test
  void requestShouldNotTryNextAddressWhenReadTimeoutIsReached() throws Exception {
    // The host name is not used by other tests, so no pooled connection is reused and the host name is resolved
    String host = "read-timeout.aia.test";
    wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(200).withFixedDelay(1000)));
    // Both addresses lead to the server, so trying the next address would resolve the host name and request again
    DnsResolver delegateDnsResolver = mockDelegateDnsResolver(host,
            InetAddress.getByName("127.0.0.1"), InetAddress.getByName("127.0.0.1"));
    SimpleHttpGetDataLoader dataLoader = createDataLoader(0);
    dataLoader.setReadTimeout(300);
    String url = "http://" + host + ":" + wireMock.getPort() + REQUEST_PATH;

    IllegalStateException exception = assertThrows(IllegalStateException.class, () -> dataLoader.request(url, true));

    assertEquals("Failed to read from '" + url + "': Read timed out", exception.getMessage());
    Mockito.verify(delegateDnsResolver, Mockito.times(1)).resolve(host);
    wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
  }

  @Test
  void requestShouldNotTryNextAddressOnServerError() throws Exception {
    // The host name is not used by other tests, so no pooled connection is reused and the host name is resolved
    String host = "server-error.aia.test";
    wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(500)));
    // Both addresses lead to the server, so trying the next address would resolve the host name and request again
    DnsResolver delegateDnsResolver = mockDelegateDnsResolver(host,
            InetAddress.getByName("127.0.0.1"), InetAddress.getByName("127.0.0.1"));
    SimpleHttpGetDataLoader dataLoader = createDataLoader(0);
    String url = "http://" + host + ":" + wireMock.getPort() + REQUEST_PATH;

    IllegalStateException exception = assertThrows(IllegalStateException.class, () -> dataLoader.request(url, true));

    assertEquals(String.format("Failed to read from '%s': Server returned HTTP response code: 500 for URL: %s",
            url, url), exception.getMessage());
    Mockito.verify(delegateDnsResolver, Mockito.times(1)).resolve(host);
    wireMock.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
  }

  @Test
  void setTotalTimeoutShouldFailOnNegativeValue() {
    SimpleHttpGetDataLoader dataLoader = createDataLoader(0);
    IllegalArgumentException exception = assertThrows(IllegalArgumentException.class,
            () -> dataLoader.setTotalTimeout(-1));
    assertEquals("Total timeout must not be negative: -1", exception.getMessage());
    assertEquals(0, dataLoader.getTotalTimeout());
  }

  @Test
  void requestShouldFailWhenTotalTimeoutIsReached_ResponseHeadersDeliveredSlowly() throws Exception {
    // Each header byte arrives well within the read timeout, so only the total timeout can abort the request
    try (ServerSocket serverSocket = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
      Thread server = new Thread(() -> dripResponseHeaders(serverSocket));
      server.setDaemon(true);
      server.start();
      String url = "http://127.0.0.1:" + serverSocket.getLocalPort() + REQUEST_PATH;
      SimpleHttpGetDataLoader dataLoader = createDataLoader(0);
      dataLoader.setReadTimeout(1000);
      dataLoader.setTotalTimeout(1500);
      long start = System.nanoTime();
      IllegalStateException exception = assertThrows(IllegalStateException.class, () -> dataLoader.request(url, true));
      long elapsedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
      assertEquals("Failed to read from '" + url + "': Total timeout of 1500 ms exceeded", exception.getMessage());
      assertTrue(elapsedMillis < 5000, "Request should be aborted soon after the total timeout, took " + elapsedMillis + " ms");
    }
  }

  @Test
  void requestShouldFailWhenTotalTimeoutIsReached_TlsHandshakeStalls() throws Exception {
    // The server accepts the connection but never answers the TLS handshake; the read timeout is longer than the test
    try (ServerSocket serverSocket = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
      Thread server = new Thread(() -> acceptAndStaySilent(serverSocket));
      server.setDaemon(true);
      server.start();
      String url = "https://127.0.0.1:" + serverSocket.getLocalPort() + REQUEST_PATH;
      SimpleHttpGetDataLoader dataLoader = createDataLoader(0);
      dataLoader.setConnectTimeout(10000);
      dataLoader.setReadTimeout(10000);
      dataLoader.setTotalTimeout(1500);
      long start = System.nanoTime();
      IllegalStateException exception = assertThrows(IllegalStateException.class, () -> dataLoader.request(url, true));
      long elapsedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
      assertEquals("Failed to read from '" + url + "': Total timeout of 1500 ms exceeded", exception.getMessage());
      assertTrue(elapsedMillis < 5000, "Request should be aborted soon after the total timeout, took " + elapsedMillis + " ms");
    }
  }

  @Test
  void requestShouldFailWhenTotalTimeoutIsReached_HttpsResponseHeadersDelayed() throws Exception {
    // The read timeout is longer than the response delay, so only the total timeout can abort the request
    wireMockHttps.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(200).withBody(MOCK_RESPONSE)
            .withFixedDelay(8000)));
    SSLContext defaultSslContext = SSLContext.getDefault();
    SSLContext.setDefault(createTrustAllSslContext());
    try {
      SimpleHttpGetDataLoader dataLoader = createDataLoader(0);
      dataLoader.setReadTimeout(10000);
      dataLoader.setTotalTimeout(1500);
      long start = System.nanoTime();
      IllegalStateException exception = assertThrows(IllegalStateException.class,
              () -> dataLoader.request(wireMockHttps.url(REQUEST_PATH), true));
      long elapsedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
      assertEquals("Failed to read from '" + wireMockHttps.url(REQUEST_PATH) + "': Total timeout of 1500 ms exceeded",
              exception.getMessage());
      assertTrue(elapsedMillis < 5000, "Request should be aborted soon after the total timeout, took " + elapsedMillis + " ms");
      wireMockHttps.verify(1, getRequestedFor(urlEqualTo(REQUEST_PATH)));
    } finally {
      SSLContext.setDefault(defaultSslContext);
    }
  }

  @Test
  void requestShouldFailWithoutReadingRestOfResponse_MaxInputSizeExceeded() {
    // The rest of the body would take 5 s to arrive; it must not be read to the end when the response is discarded
    wireMock.stubFor(get(REQUEST_PATH).willReturn(WireMock.aResponse().withStatus(200).withBody(new byte[100 * 1024])
            .withChunkedDribbleDelay(10, 5000)));
    SimpleHttpGetDataLoader dataLoader = createDataLoader(0);
    dataLoader.setMaxInputSize(1024);
    long start = System.nanoTime();
    IllegalStateException exception = assertThrows(IllegalStateException.class,
            () -> dataLoader.request(wireMock.url(REQUEST_PATH), true));
    long elapsedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
    assertEquals("Failed to read from '" + wireMock.url(REQUEST_PATH)
            + "': Response size exceeds the maximum allowed input size of 1024 bytes", exception.getMessage());
    assertTrue(elapsedMillis < 2500, "Response should be discarded without reading it to the end, took " + elapsedMillis + " ms");
  }

  @Test
  void requestShouldFailWhenTotalTimeoutIsReached_WaitingForResponseBodyOfUnspecifiedSize() throws Exception {
    // The read timeout is longer than the body delay; the request must not be reported as complete when aborted
    try (ServerSocket serverSocket = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
      Thread server = new Thread(() -> sendDelayedBodyOfUnknownSize(serverSocket, 3000, new byte[2048]));
      server.setDaemon(true);
      server.start();
      String url = "http://127.0.0.1:" + serverSocket.getLocalPort() + REQUEST_PATH;
      SimpleHttpGetDataLoader dataLoader = createDataLoader(0);
      dataLoader.setReadTimeout(5000);
      dataLoader.setTotalTimeout(500);
      long start = System.nanoTime();
      IllegalStateException exception = assertThrows(IllegalStateException.class, () -> dataLoader.request(url, true));
      long elapsedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
      assertEquals("Failed to read from '" + url + "': Total timeout of 500 ms exceeded", exception.getMessage());
      assertTrue(elapsedMillis < 2500, "Request should be aborted soon after the total timeout, took " + elapsedMillis + " ms");
    }
  }

  @Test
  void requestShouldFailWhenTotalTimeoutIsReached_ChunkExtensionDeliveredSlowly() throws Exception {
    // A chunk header that never ends, sent slowly enough to never trigger the read timeout
    assertTotalTimeoutReachedForSlowChunkedResponse("4\r\nABCD\r\n1;ext=");
  }

  @Test
  void requestShouldFailWhenTotalTimeoutIsReached_TrailerDeliveredSlowly() throws Exception {
    // A trailer header that never ends, sent slowly enough to never trigger the read timeout
    assertTotalTimeoutReachedForSlowChunkedResponse("4\r\nABCD\r\n0\r\nX-Slow-Trailer: ");
  }

  @Test
  void requestShouldFailOnTooLongTrailerLine() throws Exception {
    String trailer = "X-Long-Trailer: " + StringUtils.repeat('a', 10000) + "\r\n";
    try (ServerSocket serverSocket = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
      String url = startServer(serverSocket, socket -> sendResponse(socket,
              "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nABCD\r\n0\r\n" + trailer + "\r\n"));
      IllegalStateException exception = assertThrows(IllegalStateException.class,
              () -> createDataLoader(0).request(url, true));
      assertEquals("Failed to read from '" + url + "': Maximum line length limit exceeded", exception.getMessage());
    }
  }

  @Test
  void requestShouldFailOnTooLongResponseHeaderLine() throws Exception {
    String header = "X-Long-Header: " + StringUtils.repeat('a', 10000) + "\r\n";
    try (ServerSocket serverSocket = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
      String url = startServer(serverSocket, socket -> sendResponse(socket,
              "HTTP/1.1 200 OK\r\n" + header + "Content-Length: 4\r\n\r\nABCD"));
      IllegalStateException exception = assertThrows(IllegalStateException.class,
              () -> createDataLoader(0).request(url, true));
      assertEquals("Failed to read from '" + url + "': Maximum line length limit exceeded", exception.getMessage());
    }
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

  private static void acceptAndStaySilent(ServerSocket serverSocket) {
    try (Socket socket = serverSocket.accept()) {
      while (socket.getInputStream().read() >= 0) {
        // Discard whatever the client sends until it closes the connection
      }
    } catch (IOException e) {
      // The client has aborted the request
    }
  }

  private static void assertTotalTimeoutReachedForSlowChunkedResponse(String bodyPrefix) throws Exception {
    try (ServerSocket serverSocket = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
      String url = startServer(serverSocket, socket -> dripChunkedResponse(socket, bodyPrefix));
      SimpleHttpGetDataLoader dataLoader = createDataLoader(0);
      dataLoader.setReadTimeout(1000);
      dataLoader.setTotalTimeout(1500);
      long start = System.nanoTime();
      IllegalStateException exception = assertThrows(IllegalStateException.class, () -> dataLoader.request(url, true));
      long elapsedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
      assertEquals("Failed to read from '" + url + "': Total timeout of 1500 ms exceeded", exception.getMessage());
      assertTrue(elapsedMillis < 5000, "Request should be aborted soon after the total timeout, took " + elapsedMillis + " ms");
    }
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
   * Sends the response headers and the beginning of a chunked response body, and then keeps sending one more byte
   * every 200 ms for at most 10 seconds.
   */
  private static void dripChunkedResponse(Socket socket, String bodyPrefix) {
    try {
      readRequestHeaders(socket);
      OutputStream out = socket.getOutputStream();
      out.write(("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + bodyPrefix).getBytes(StandardCharsets.US_ASCII));
      out.flush();
      for (int i = 0; i < 50; ++i) {
        Thread.sleep(200);
        out.write('a');
        out.flush();
      }
    } catch (IOException | InterruptedException e) {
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

  /**
   * The server certificate of {@link #wireMockHttps} is not trusted by default, and the SSL truststore system
   * properties cannot be changed during a JVM run (see the disabled HTTPS redirect tests), so certificate validation
   * is disabled for the duration of a test instead.
   */
  private static SSLContext createTrustAllSslContext() throws Exception {
    X509TrustManager trustAllManager = new X509TrustManager() {
      @Override
      public void checkClientTrusted(X509Certificate[] chain, String authType) {
      }

      @Override
      public void checkServerTrusted(X509Certificate[] chain, String authType) {
      }

      @Override
      public X509Certificate[] getAcceptedIssuers() {
        return new X509Certificate[0];
      }
    };
    SSLContext sslContext = SSLContext.getInstance("TLS");
    sslContext.init(null, new TrustManager[] {trustAllManager}, null);
    return sslContext;
  }

  private static void dripResponseHeaders(ServerSocket serverSocket) {
    try (Socket socket = serverSocket.accept()) {
      OutputStream out = socket.getOutputStream();
      out.write("HTTP/1.1 200 OK\r\nX-Slow-Header: ".getBytes(StandardCharsets.US_ASCII));
      out.flush();
      while (true) {
        Thread.sleep(200);
        out.write('a');
        out.flush();
      }
    } catch (IOException | InterruptedException e) {
      // The client has aborted the request
    }
  }

  private static void sendDelayedBodyOfUnknownSize(ServerSocket serverSocket, long delayMillis, byte[] body) {
    try (Socket socket = serverSocket.accept()) {
      OutputStream out = socket.getOutputStream();
      out.write("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
      out.flush();
      Thread.sleep(delayMillis);
      out.write(body);
      out.flush();
    } catch (IOException | InterruptedException e) {
      // The client has aborted the request
    }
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

  private static InetAddress ipv4Address(int lastByte) throws UnknownHostException {
    return InetAddress.getByAddress("aia.test", new byte[]{(byte) 192, 0, 2, (byte) lastByte});
  }

  private static void mockDelegateDnsResolver(InetAddress... addresses) throws UnknownHostException {
    mockDelegateDnsResolver("aia.test", addresses);
  }

  private static DnsResolver mockDelegateDnsResolver(String host, InetAddress... addresses)
          throws UnknownHostException {
    DnsResolver delegateDnsResolver = Mockito.mock(DnsResolver.class);
    Mockito.doReturn(addresses).when(delegateDnsResolver).resolve(host);
    SimpleHttpGetDataLoader.delegateDnsResolver = delegateDnsResolver;
    return delegateDnsResolver;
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
