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

import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.spi.client.http.DataLoader;
import eu.europa.esig.dss.spi.exception.DSSExternalResourceException;
import eu.europa.esig.dss.spi.x509.aia.DefaultAIASource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * An AIA source that tries at most the given number of distinct CA issuers URLs of a certificate, and no further CA
 * issuers URLs at all once its requests have taken the given total time.
 * The URLs are tried in the order they appear in the certificate, until one of them succeeds. Duplicate URLs are not
 * counted. If a certificate has more distinct URLs than allowed, only the first ones are tried and a warning is logged.
 * The total time of the requests is counted over the lifetime of this AIA source; a request in progress is not aborted
 * when the total time is exceeded.
 */
class CaIssuersRequestLimitingAiaSource extends DefaultAIASource {

  private static final Logger LOGGER = LoggerFactory.getLogger(CaIssuersRequestLimitingAiaSource.class);

  private final int maxCaIssuersUrls;
  private final int maxCaIssuersTotalTimeInMillis;
  private final AtomicLong caIssuersRequestsTotalTimeInNanos = new AtomicLong();

  /**
   * @param dataLoader                    data loader for fetching the issuer certificates
   * @param maxCaIssuersUrls              maximum number of distinct CA issuers URLs to try per certificate, zero if
   *                                      unlimited
   * @param maxCaIssuersTotalTimeInMillis maximum total time of all CA issuers requests in milliseconds, zero if
   *                                      unlimited
   */
  CaIssuersRequestLimitingAiaSource(DataLoader dataLoader, int maxCaIssuersUrls, int maxCaIssuersTotalTimeInMillis) {
    super(dataLoader);
    this.maxCaIssuersUrls = maxCaIssuersUrls;
    this.maxCaIssuersTotalTimeInMillis = maxCaIssuersTotalTimeInMillis;
  }

  @Override
  protected List<String> getCAIssuersUrls(CertificateToken certificateToken) {
    if (isTotalTimeExceeded()) {
      LOGGER.warn("Issuer of the certificate with DSS ID <{}> will not be fetched from AIA: the limit of {} ms for the"
              + " total time of CA issuers requests has been exceeded",
              certificateToken.getDSSIdAsString(), maxCaIssuersTotalTimeInMillis);
      return Collections.emptyList();
    }
    List<String> urls = new ArrayList<>(new LinkedHashSet<>(super.getCAIssuersUrls(certificateToken)));
    if (maxCaIssuersUrls > 0 && urls.size() > maxCaIssuersUrls) {
      LOGGER.warn("Certificate with DSS ID <{}> has {} distinct CA issuers URLs, only the first {} will be tried",
              certificateToken.getDSSIdAsString(), urls.size(), maxCaIssuersUrls);
      return urls.subList(0, maxCaIssuersUrls);
    }
    return urls;
  }

  @Override
  protected byte[] executeCAIssuersRequest(String url) {
    if (isTotalTimeExceeded()) {
      // The remaining URLs of the certificate are skipped one by one, as a failed request would be
      throw new DSSExternalResourceException(
              "The limit of " + maxCaIssuersTotalTimeInMillis
                      + " ms for the total time of CA issuers requests has been exceeded");
    }
    long start = System.nanoTime();
    try {
      return super.executeCAIssuersRequest(url);
    } finally {
      caIssuersRequestsTotalTimeInNanos.addAndGet(System.nanoTime() - start);
    }
  }

  private boolean isTotalTimeExceeded() {
    return maxCaIssuersTotalTimeInMillis > 0
            && TimeUnit.NANOSECONDS.toMillis(caIssuersRequestsTotalTimeInNanos.get()) >= maxCaIssuersTotalTimeInMillis;
  }

}
