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

import eu.europa.esig.dss.spi.client.http.DataLoader;
import org.apache.commons.lang3.NotImplementedException;
import org.apache.commons.lang3.StringUtils;
import org.apache.hc.client5.http.ConnectTimeoutException;
import org.apache.hc.client5.http.DnsResolver;
import org.apache.hc.client5.http.SystemDefaultDnsResolver;
import org.apache.hc.client5.http.classic.methods.HttpGet;
import org.apache.hc.client5.http.classic.methods.HttpUriRequestBase;
import org.apache.hc.client5.http.config.ConnectionConfig;
import org.apache.hc.client5.http.config.RequestConfig;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.client5.http.impl.io.ManagedHttpClientConnectionFactory;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManager;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder;
import org.apache.hc.client5.http.impl.routing.SystemDefaultRoutePlanner;
import org.apache.hc.client5.http.ssl.DefaultClientTlsStrategy;
import org.apache.hc.core5.http.ClassicHttpResponse;
import org.apache.hc.core5.http.Header;
import org.apache.hc.core5.http.HttpEntity;
import org.apache.hc.core5.http.config.Http1Config;
import org.apache.hc.core5.io.Closer;
import org.apache.hc.core5.util.TimeValue;
import org.apache.hc.core5.util.Timeout;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.net.ssl.SSLException;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.MalformedURLException;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URL;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * A simple data loader that supports HTTP GET methods and redirects with protocol change.
 */
class SimpleHttpGetDataLoader implements DataLoader {

  private static final Logger LOGGER = LoggerFactory.getLogger(SimpleHttpGetDataLoader.class);

  private static final int[] ALLOWED_REDIRECT_STATUSES = {
          HttpURLConnection.HTTP_MOVED_PERM, // 301 Moved Permanently
          HttpURLConnection.HTTP_MOVED_TEMP, // 302 Found (previously Moved Temporarily)
          HttpURLConnection.HTTP_SEE_OTHER, // 303 See Other
          307, // Temporary Redirect
          308, // Permanent Redirect
  };

  private static final String[] ALLOWED_PROTOCOLS = {"http", "https"};
  private static final String REDIRECT_URL_HEADER = "Location";
  private static final String USER_AGENT_HEADER = "User-Agent";
  private static final String LEGAL_URI_PATH_AND_QUERY_SYMBOLS = "-._~!$&'()*+,;=:@/?";
  private static final int BUFFER_SIZE = 8192;
  /**
   * The largest response that can be accumulated into a byte array. Exceeding it would fail with an
   * {@link OutOfMemoryError} instead of a regular I/O error, so it is enforced even when no maximum input size is set.
   */
  private static final int MAX_ARRAY_LENGTH = Integer.MAX_VALUE - 8;
  private static final int MAX_HEADER_LINE_LENGTH = 8192;
  private static final int MAX_HEADER_COUNT = 100;
  private static final TimeValue MAX_IDLE_CONNECTION_TIME = TimeValue.ofSeconds(5);
  private static final TimeValue VALIDATE_CONNECTION_AFTER_INACTIVITY = TimeValue.ofSeconds(1);

  /**
   * The total timeout canceller of the request being executed in the current thread, so that the DNS resolver and
   * the TLS socket strategy can stop the request if the total timeout has been exceeded before they are called, and
   * the DNS resolver can select the address to be tried.
   */
  private static final ThreadLocal<TotalTimeoutCanceller> CURRENT_CANCELLER = new ThreadLocal<>();

  /**
   * Resolves host names before {@link SingleAddressDnsResolver} selects the address to be tried. Replaceable in tests.
   */
  static volatile DnsResolver delegateDnsResolver = SystemDefaultDnsResolver.INSTANCE;

  /**
   * HTTP clients shared by all instances of this data loader, so that connections are reused across requests, like
   * HttpURLConnection does. Keyed by connect timeout, as unlike the other settings, it cannot be set per request.
   */
  private static final ConcurrentMap<Integer, SharedHttpClient> SHARED_HTTP_CLIENTS = new ConcurrentHashMap<>();

  /**
   * Aborts requests that exceed the total timeout and closes idle pooled connections. A single daemon thread is started
   * on demand and stops after being idle for a while, so no thread is left running when there is nothing to do.
   */
  private static final ScheduledThreadPoolExecutor SCHEDULER = createScheduler();

  private String userAgent = null;
  private int followRedirects = 0;
  private int connectTimeout = 2000;
  private int readTimeout = 2000;
  private int maxInputSize = 0;
  private int totalTimeout = 0;

  /**
   * Execute a HTTP GET operation.
   * @param url the url to access
   * @return {@code byte} array of obtained data
   */
  @Override
  public byte[] get(String url) {
    return request(url, false);
  }

  /**
   * Operation not supported. Throws {@link NotImplementedException}.
   * @param urlStrings not used
   * @return not used
   */
  @Override
  public DataAndUrl get(List<String> urlStrings) {
    throw new NotImplementedException("Bulk HTTP GET is not supported");
  }

  /**
   * Execute a HTTP GET operation with indication concerning the mandatory nature of the operation.
   * @param url the url to access
   * @param refresh whether the cached data should be refreshed or not
   * @return {@code byte} array of obtained data
   */
  public byte[] get(String url, boolean refresh) {
    return request(url, refresh);
  }

  /**
   * Operation not supported. Throws {@link NotImplementedException}.
   * @param url not used
   * @param content not used
   * @return not used
   */
  @Override
  public byte[] post(String url, byte[] content) {
    throw new NotImplementedException("HTTP POST is not supported");
  }

  /**
   * Operation not supported. Throws {@link NotImplementedException}.
   * @param contentType not used
   */
  @Override
  public void setContentType(String contentType) {
    throw new NotImplementedException("Setting the Content-Type is not supported");
  }

  /**
   * Sets the user agent string for User-Agent header.
   * @param userAgent user agent string
   */
  public void setUserAgent(String userAgent) {
    this.userAgent = userAgent;
  }

  /**
   * Gets the the currently set user agent string or null if not specified.
   * @return current user agent string
   */
  public String getUserAgent() {
    return userAgent;
  }

  /**
   * Sets the maximum number of redirects to follow. A value larger that 0 enables following redirects.
   * @param followRedirects redirects to follow
   */
  public void setFollowRedirects(int followRedirects) {
    this.followRedirects = followRedirects;
  }

  /**
   * Gets the maximum number of redirects allowed to follow.
   * @return redirects to follow
   */
  public int getFollowRedirects() {
    return followRedirects;
  }

  /**
   * Sets a specified timeout value, in milliseconds, to be used when opening a communications link to the resource referenced.
   * A timeout of zero is interpreted as an infinite timeout.
   * @param connectTimeout timeout value in milliseconds
   */
  public void setConnectTimeout(int connectTimeout) {
    this.connectTimeout = connectTimeout;
  }

  /**
   * Gets the currently set connect timeout value, in milliseconds.
   * @return currently set timeout value in milliseconds
   */
  public int getConnectTimeout() {
    return connectTimeout;
  }

  /**
   * Sets the read timeout to a specified timeout, in milliseconds.
   * A non-zero value specifies the timeout when reading from a stream when a connection is established to a resource.
   * A timeout of zero is interpreted as an infinite timeout.
   * @param readTimeout timeout value in milliseconds
   */
  public void setReadTimeout(int readTimeout) {
    this.readTimeout = readTimeout;
  }

  /**
   * Gets the currently set read timeout value, in milliseconds.
   * @return currently set timeout value in milliseconds
   */
  public int getReadTimeout() {
    return readTimeout;
  }

  /**
   * Sets the maximum allowed size of a response body, in bytes.
   * A value of zero is interpreted as unlimited, in which case the response body is still limited to what fits into
   * a byte array.
   * The response headers and trailers are not covered by this limit; instead, each header line is limited to
   * {@value #MAX_HEADER_LINE_LENGTH} characters and the number of headers to {@value #MAX_HEADER_COUNT}.
   * @param maxInputSize maximum response size in bytes
   * @throws IllegalArgumentException if the specified size is negative
   */
  public void setMaxInputSize(int maxInputSize) {
    if (maxInputSize < 0) {
      throw new IllegalArgumentException("Max input size must not be negative: " + maxInputSize);
    }
    this.maxInputSize = maxInputSize;
  }

  /**
   * Gets the currently set maximum allowed size of a response body, in bytes.
   * @return maximum response size in bytes, zero if unlimited
   */
  public int getMaxInputSize() {
    return maxInputSize;
  }

  /**
   * Sets the maximum total time, in milliseconds, that a single request is allowed to take, counted from the start of
   * the request. This covers connecting, the TLS handshake, following redirects, receiving the response headers and
   * reading the response body, including the chunked transfer coding metadata and trailers. When the total timeout is
   * exceeded, the request is aborted by closing its connection. This prevents a server from keeping a request alive
   * indefinitely by sending the response slowly enough to never trigger the read timeout.
   * Resolving the host name cannot be aborted and is bounded only by the system resolver, but if the total timeout is
   * exceeded meanwhile, no connection is attempted afterwards. The addresses of a host are tried one by one, each with
   * the full connect timeout, and no further address is tried once the total timeout has been exceeded.
   * A value of zero is interpreted as unlimited, in which case nothing limits the number of addresses tried.
   * @param totalTimeout total timeout value in milliseconds
   * @throws IllegalArgumentException if the specified timeout is negative
   */
  public void setTotalTimeout(int totalTimeout) {
    if (totalTimeout < 0) {
      throw new IllegalArgumentException("Total timeout must not be negative: " + totalTimeout);
    }
    this.totalTimeout = totalTimeout;
  }

  /**
   * Gets the currently set total timeout value, in milliseconds.
   * @return currently set total timeout value in milliseconds, zero if unlimited
   */
  public int getTotalTimeout() {
    return totalTimeout;
  }

  protected byte[] request(String url, boolean refresh) {
    SharedHttpClient sharedHttpClient = SHARED_HTTP_CLIENTS.computeIfAbsent(connectTimeout, SharedHttpClient::new);
    TotalTimeoutCanceller canceller = new TotalTimeoutCanceller();
    ScheduledFuture<?> totalTimeoutTask = totalTimeout > 0
            ? SCHEDULER.schedule(canceller, totalTimeout, TimeUnit.MILLISECONDS)
            : null;
    CURRENT_CANCELLER.set(canceller);
    try {
      byte[] response = request(sharedHttpClient.httpClient, getHttpUrl(url, Optional.empty()), canceller);
      // A response of unspecified size, whose connection was closed by the canceller, may appear to be complete
      if (canceller.isTimedOut()) {
        throw new SocketTimeoutException(createTotalTimeoutExceededMessage());
      }
      return response;
    } catch (IOException | RuntimeException e) {
      Exception failure = e;
      if (canceller.isTimedOut()) {
        // Aborting a request from another thread may surface as any kind of exception
        failure = new SocketTimeoutException(createTotalTimeoutExceededMessage());
        failure.initCause(e);
      } else if (e instanceof RuntimeException) {
        throw (RuntimeException) e;
      }
      throw new IllegalStateException("Failed to read from '" + url + "': " + failure.getMessage(), failure);
    } finally {
      CURRENT_CANCELLER.remove();
      if (totalTimeoutTask != null) totalTimeoutTask.cancel(false);
      // The connection may have been returned to the pool, so make sure it is closed if it is not reused
      sharedHttpClient.scheduleIdleConnectionCleanup();
    }
  }

  private byte[] request(CloseableHttpClient httpClient, URL url, TotalTimeoutCanceller canceller) throws IOException {
    for (int redirects = 0; ; ) {
      HttpGet request = createRequest(url);
      if (!canceller.setCurrentRequest(request)) {
        // The total timeout was exceeded before this request (e.g. a redirect or the next address) could be started
        throw new SocketTimeoutException(createTotalTimeoutExceededMessage());
      }
      ClassicHttpResponse response;
      try {
        response = httpClient.executeOpen(null, request, null);
      } catch (SocketException | ConnectTimeoutException | SSLException e) {
        // After the total timeout, the failure is reported as such and no further address is tried
        if (!canceller.isTimedOut() && canceller.tryNextAddress()) {
          LOGGER.debug("Connecting to '{}' failed, trying the next address of the host: {}", url, e.toString());
          continue;
        }
        throw e;
      }
      canceller.resetAddressIndex();
      // Closing a response that has not been read completely would read the rest of it in order to reuse the
      // connection, so the connection is discarded instead, unless there is nothing left to read
      boolean discardConnection = true;
      try {
        int httpStatus = response.getCode();
        if (redirects < followRedirects && shouldRedirect(httpStatus)) {
          Header redirectUrl = response.getLastHeader(REDIRECT_URL_HEADER);
          if (redirectUrl == null || StringUtils.isBlank(redirectUrl.getValue())) {
            LOGGER.warn("Received HTTP {} from '{}', but no redirect URL provided", httpStatus, url);
          } else {
            LOGGER.debug("Received HTTP {} from '{}', redirecting to '{}'", httpStatus, url, redirectUrl.getValue());
            url = getHttpUrl(redirectUrl.getValue(), Optional.of(url));
            discardConnection = response.getEntity() != null && response.getEntity().getContentLength() != 0L;
            ++redirects;
            continue;
          }
        }
        byte[] body = readFromResponse(response, url);
        discardConnection = false;
        return body;
      } finally {
        if (discardConnection) {
          request.cancel();
        }
        Closer.closeQuietly(response);
      }
    }
  }

  private HttpGet createRequest(URL url) {
    HttpGet request = new HttpGet(toRequestUri(url));
    if (StringUtils.isNotBlank(userAgent)) {
      request.setHeader(USER_AGENT_HEADER, userAgent);
    }
    request.setConfig(RequestConfig.custom().setResponseTimeout(Timeout.ofMilliseconds(readTimeout)).build());
    return request;
  }

  /**
   * Converts the URL into a request URI the way HttpURLConnection sends it: existing percent-encoded octets are kept
   * as they are, and only characters that are illegal in a URI (e.g. spaces) are percent-encoded. The single-argument
   * URI constructor is used, as it also accepts host names that are not strictly valid (e.g. containing underscores).
   */
  static URI toRequestUri(URL url) {
    StringBuilder uri = new StringBuilder(url.getProtocol()).append("://").append(url.getHost());
    if (url.getPort() != -1) {
      uri.append(':').append(url.getPort());
    }
    byte[] file = url.getFile().getBytes(StandardCharsets.UTF_8);
    for (int i = 0; i < file.length; ++i) {
      int octet = file[i] & 0xFF;
      if (octet == '%' ? isPercentEncodedOctet(file, i) : isLegalUriCharacter(octet)) {
        uri.append((char) octet);
      } else {
        uri.append('%').append(Character.toUpperCase(Character.forDigit(octet >> 4, 16)))
                .append(Character.toUpperCase(Character.forDigit(octet & 0xF, 16)));
      }
    }
    try {
      return new URI(uri.toString());
    } catch (URISyntaxException e) {
      throw new IllegalStateException("Invalid URL: " + url, e);
    }
  }

  private static boolean isPercentEncodedOctet(byte[] bytes, int percentIndex) {
    return percentIndex + 2 < bytes.length
            && Character.digit(bytes[percentIndex + 1], 16) >= 0
            && Character.digit(bytes[percentIndex + 2], 16) >= 0;
  }

  private static boolean isLegalUriCharacter(int octet) {
    return (octet >= 'a' && octet <= 'z') || (octet >= 'A' && octet <= 'Z') || (octet >= '0' && octet <= '9')
            || LEGAL_URI_PATH_AND_QUERY_SYMBOLS.indexOf(octet) >= 0;
  }

  private static URL getHttpUrl(String urlString, Optional<URL> base) {
    URL url;

    try {
      if (base.isPresent()) {
        url = new URL(base.get(), urlString);
      } else {
        url = new URL(urlString);
      }
    } catch (MalformedURLException e) {
      throw new IllegalStateException("Invalid URL: " + urlString, e);
    }

    for (String allowedProtocol : ALLOWED_PROTOCOLS) {
      if (allowedProtocol.equalsIgnoreCase(url.getProtocol())) {
        return url;
      }
    }

    throw new IllegalStateException("Unsupported protocol: " + url.getProtocol());
  }

  private byte[] readFromResponse(ClassicHttpResponse response, URL url) throws IOException {
    int httpStatus = response.getCode();
    // Report errors in the same way as HttpURLConnection, which this data loader was originally built on
    if (httpStatus == HttpURLConnection.HTTP_NOT_FOUND || httpStatus == HttpURLConnection.HTTP_GONE) {
      throw new FileNotFoundException(url.toString());
    } else if (httpStatus >= HttpURLConnection.HTTP_BAD_REQUEST) {
      throw new IOException("Server returned HTTP response code: " + httpStatus + " for URL: " + url);
    }

    HttpEntity entity = response.getEntity();
    if (entity == null) {
      // A response that cannot have a body, e.g. 304 Not Modified
      return new byte[0];
    }
    long contentLength = entity.getContentLength();
    if (contentLength >= 0L) {
      LOGGER.debug("Reading response of specific size: {}", contentLength);
      if (isMaxInputSizeExceeded(contentLength)) {
        throw createMaxInputSizeExceededException();
      }
      if (contentLength > Integer.MAX_VALUE) {
        throw new IOException("Unsupported Content-Length: " + contentLength);
      }
    } else {
      LOGGER.debug("Reading response of unspecified size");
    }
    // Not closed here, as closing would read the rest of the response body; it is discarded with the response instead
    return readFromInputStream(entity.getContent(), contentLength);
  }

  /**
   * Reads the response body, up to the specified content length if it is known (non-negative), or until the end of
   * the stream otherwise. The content length declared by the server is not trusted for preallocating memory: the
   * buffer grows only as data actually arrives.
   */
  private byte[] readFromInputStream(InputStream in, long contentLength) throws IOException {
    boolean lengthKnown = contentLength >= 0L;
    ByteArrayOutputStream out = new ByteArrayOutputStream(lengthKnown ? (int) Math.min(contentLength, BUFFER_SIZE) : BUFFER_SIZE);
    byte[] buffer = new byte[BUFFER_SIZE];
    long remaining = lengthKnown ? contentLength : Long.MAX_VALUE;

    while (remaining > 0L) {
      int read = in.read(buffer, 0, (int) Math.min(buffer.length, remaining));
      if (read < 0) {
        if (lengthKnown) {
          throw new EOFException("Unexpected end of stream");
        }
        break;
      }
      long size = (long) out.size() + read;
      if (isMaxInputSizeExceeded(size)) {
        throw createMaxInputSizeExceededException();
      }
      if (size > MAX_ARRAY_LENGTH) {
        throw new IOException("Response size exceeds the maximum supported size of " + MAX_ARRAY_LENGTH + " bytes");
      }
      out.write(buffer, 0, read);
      remaining -= read;
    }
    return out.toByteArray();
  }

  private boolean isMaxInputSizeExceeded(long size) {
    return maxInputSize > 0 && size > maxInputSize;
  }

  private IOException createMaxInputSizeExceededException() {
    return new IOException("Response size exceeds the maximum allowed input size of " + maxInputSize + " bytes");
  }

  private String createTotalTimeoutExceededMessage() {
    return "Total timeout of " + totalTimeout + " ms exceeded";
  }

  private static boolean shouldRedirect(int httpStatus) {
    for (int allowedRedirectStatus : ALLOWED_REDIRECT_STATUSES) {
      if (httpStatus == allowedRedirectStatus) return true;
    }
    return false;
  }

  private static ScheduledThreadPoolExecutor createScheduler() {
    ScheduledThreadPoolExecutor scheduler = new ScheduledThreadPoolExecutor(1, runnable -> {
      Thread thread = new Thread(runnable, "dd4j-aia-loader-scheduler");
      thread.setDaemon(true);
      // The thread is shared and long-lived, so it must not retain the class loader of whoever created it
      thread.setContextClassLoader(null);
      return thread;
    });
    scheduler.setKeepAliveTime(30, TimeUnit.SECONDS);
    scheduler.allowCoreThreadTimeOut(true);
    scheduler.setRemoveOnCancelPolicy(true);
    return scheduler;
  }

  /**
   * Tells whether the total timeout of the request being executed in the current thread has been exceeded.
   * Returns {@code false} if no request is being executed in the current thread.
   */
  private static boolean isCurrentRequestTimedOut() {
    TotalTimeoutCanceller canceller = CURRENT_CANCELLER.get();
    return canceller != null && canceller.isTimedOut();
  }

  /**
   * An HTTP client with a connection pool. The proxy and TLS settings are taken from the JVM defaults and system
   * properties at the time of each connection, like {@link HttpURLConnection} does.
   * The pool does not limit the number of connections, so that slow servers cannot exhaust it.
   */
  private static final class SharedHttpClient {

    private final PoolingHttpClientConnectionManager connectionManager;
    private final CloseableHttpClient httpClient;
    private final AtomicBoolean idleConnectionCleanupScheduled = new AtomicBoolean();

    SharedHttpClient(int connectTimeout) {
      connectionManager = PoolingHttpClientConnectionManagerBuilder.create()
              .setDnsResolver(SingleAddressDnsResolver.INSTANCE)
              .setTlsSocketStrategy((socket, target, port, attachment, context) -> {
                if (isCurrentRequestTimedOut()) {
                  // The request was aborted after the socket was created but before it was bound to the connection,
                  // so aborting did not close the socket, and nothing would abort this handshake anymore
                  throw new IllegalStateException("Total timeout exceeded before TLS handshake");
                }
                return DefaultClientTlsStrategy.createSystemDefault().upgrade(socket, target, port, attachment, context);
              })
              .setDefaultConnectionConfig(ConnectionConfig.custom()
                      .setConnectTimeout(Timeout.ofMilliseconds(connectTimeout))
                      // Requests are not retried, so check that a reused connection has not been closed by the server
                      .setValidateAfterInactivity(VALIDATE_CONNECTION_AFTER_INACTIVITY)
                      .build())
              .setConnectionFactory(ManagedHttpClientConnectionFactory.builder()
                      .http1Config(Http1Config.custom()
                              .setMaxLineLength(MAX_HEADER_LINE_LENGTH)
                              .setMaxHeaderCount(MAX_HEADER_COUNT)
                              .build())
                      .build())
              .setMaxConnTotal(Integer.MAX_VALUE)
              .setMaxConnPerRoute(Integer.MAX_VALUE)
              .build();
      httpClient = HttpClients.custom()
              .useSystemProperties()
              .setRoutePlanner(new SystemDefaultRoutePlanner(null)) // Uses the default proxy selector of the moment
              .setConnectionManager(connectionManager)
              .disableRedirectHandling() // Redirects are followed manually, only to allowed protocols
              .disableAutomaticRetries()
              .disableContentCompression() // The response is returned as received
              .disableCookieManagement()
              .build();
    }

    /**
     * Closes the pooled connections that have been idle for too long, and keeps doing so periodically for as long as
     * there are pooled connections left. At most one cleanup is scheduled at a time.
     */
    private void scheduleIdleConnectionCleanup() {
      if (idleConnectionCleanupScheduled.compareAndSet(false, true)) {
        SCHEDULER.schedule(this::closeIdleConnections,
                MAX_IDLE_CONNECTION_TIME.getDuration(), MAX_IDLE_CONNECTION_TIME.getTimeUnit());
      }
    }

    private void closeIdleConnections() {
      idleConnectionCleanupScheduled.set(false);
      connectionManager.closeIdle(MAX_IDLE_CONNECTION_TIME);
      if (connectionManager.getTotalStats().getAvailable() > 0) {
        scheduleIdleConnectionCleanup();
      }
    }
  }

  /**
   * Resolves host names and returns only the address to be tried by the current connection attempt (see
   * {@link TotalTimeoutCanceller#selectAddress(InetAddress[])}). The HTTP client would try all returned addresses one
   * by one, each with the full connect timeout, without checking whether the request has been aborted in between, so
   * the next address is tried by a new request of {@link SimpleHttpGetDataLoader} instead, after checking the total
   * timeout.
   * Resolving a host name cannot be aborted, so if the total timeout of the current request is exceeded meanwhile, the
   * request is stopped before connecting.
   */
  static final class SingleAddressDnsResolver implements DnsResolver {

    static final SingleAddressDnsResolver INSTANCE = new SingleAddressDnsResolver();

    @Override
    public InetAddress[] resolve(String host) throws UnknownHostException {
      long start = System.nanoTime();
      InetAddress[] addresses = delegateDnsResolver.resolve(host);
      if (isCurrentRequestTimedOut()) {
        // The request fails with a total timeout message that does not tell that the time was spent on resolving
        LOGGER.warn("Resolving host name '{}' took {} ms and the total timeout was exceeded meanwhile,"
                + " no connection is attempted", host, TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start));
        // A DNS resolver may only throw UnknownHostException, which the request reports as a total timeout failure
        throw new UnknownHostException("Total timeout exceeded while resolving host name: " + host);
      }
      TotalTimeoutCanceller canceller = CURRENT_CANCELLER.get();
      return new InetAddress[] {canceller == null ? addresses[0] : canceller.selectAddress(addresses)};
    }

    @Override
    public String resolveCanonicalHostname(String host) throws UnknownHostException {
      return delegateDnsResolver.resolveCanonicalHostname(host);
    }
  }

  /**
   * Aborts the request in progress when the total timeout is exceeded. Cancelling a request closes its connection
   * immediately, which makes a blocked connect, TLS handshake or read fail. A host name being resolved cannot be
   * aborted (see {@link SingleAddressDnsResolver}).
   * Also keeps track of which address of the host the current connection attempt uses. The address position is read
   * and changed only by the thread executing the request.
   */
  static final class TotalTimeoutCanceller implements Runnable {

    private HttpUriRequestBase currentRequest;
    private boolean timedOut;
    private int addressIndex;
    private boolean hasUntriedAddresses;

    /**
     * Selects the address to be tried by the current connection attempt from the resolved addresses of the host.
     */
    InetAddress selectAddress(InetAddress[] addresses) {
      int index = Math.min(addressIndex, addresses.length - 1);
      hasUntriedAddresses = index + 1 < addresses.length;
      return addresses[index];
    }

    /**
     * Moves on to the next address of the host after a failed connection attempt.
     *
     * @return {@code true} if the host has an address that has not been tried yet, {@code false} otherwise
     */
    boolean tryNextAddress() {
      if (!hasUntriedAddresses) {
        return false;
      }
      ++addressIndex;
      return true;
    }

    /**
     * Starts from the first address again, e.g. for the host of a redirect.
     */
    void resetAddressIndex() {
      addressIndex = 0;
    }

    /**
     * Registers the request that is about to be executed, unless the total timeout has already been exceeded.
     * Checking and registering under the same lock ensures that a timeout is never missed between two requests.
     *
     * @return {@code true} if the request was registered, {@code false} if the total timeout has been exceeded
     */
    synchronized boolean setCurrentRequest(HttpUriRequestBase request) {
      if (timedOut) {
        return false;
      }
      currentRequest = request;
      // An attempt that does not resolve the host name (e.g. uses a pooled connection) has no next address
      hasUntriedAddresses = false;
      return true;
    }

    synchronized boolean isTimedOut() {
      return timedOut;
    }

    @Override
    public synchronized void run() {
      timedOut = true;
      if (currentRequest != null) {
        currentRequest.cancel();
      }
    }
  }
}
