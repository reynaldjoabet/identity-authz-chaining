package identitychaining.core.keyfetch

import java.time.Instant

import identitychaining.core.domain.*
import identitychaining.core.domain.keys.RemoteKeyLocation

/** A line to log about fetching keys, whichever logging library writes it. */
private[identitychaining] final case class KeyFetchLog(
    level: KeyFetchLog.Level,
    message: String,
    context: Map[String, String]
)

private[identitychaining] object KeyFetchLog {

  enum Level derives CanEqual {
    case Info, Warn, Error
  }

  def noKeysLeft(location: RemoteKeyLocation, error: String): KeyFetchLog =
    line(
      location,
      Level.Error,
      s"Fetching the keys from $location failed, and no earlier keys are usable: requests that need them " +
        s"fail with temporarily_unavailable until a fetch works. $error"
    )

  def usingStaleKeys(location: RemoteKeyLocation, error: String, fetchedAt: Instant): KeyFetchLog =
    line(
      location,
      Level.Warn,
      s"Fetching the keys from $location failed; still using the keys fetched at $fetchedAt. $error"
    )

  def recovered(location: RemoteKeyLocation): KeyFetchLog =
    line(location, Level.Info, s"Fetched the keys from $location again after a failure")

  def weakKeysIgnored(location: RemoteKeyLocation, url: HttpsUrl, count: Int): KeyFetchLog =
    line(
      location,
      Level.Warn,
      s"Ignored $count RSA key(s) under ${VerificationKeys.MinRsaBits} bits in the JWK Set at $url"
    )

  private def line(location: RemoteKeyLocation, level: Level, message: String): KeyFetchLog = {
    val context: (String, String) = location match {
      case RemoteKeyLocation.JwksUrl(url)         => "jwks_uri" -> url
      case RemoteKeyLocation.FromMetadata(issuer) => "issuer"   -> issuer
    }
    KeyFetchLog(level, message, Map(context))
  }
}
