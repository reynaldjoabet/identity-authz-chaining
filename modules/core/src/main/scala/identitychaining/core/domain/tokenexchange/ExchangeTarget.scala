package identitychaining.core.domain.tokenexchange

import identitychaining.core.domain.*

/** How a token exchange request names domain B (RFC 8693 section 2.1): by `resource`, by `audience`, or by both. RFC
  * 10092 section 2.3.1 requires one of them, so there is no case for neither.
  */
enum ExchangeTarget derives CanEqual {

  /** By URI, e.g. the issuer of B's AS. */
  case ByResource(uri: ResourceUri)

  /** By a name A's AS knows it by. */
  case ByAudience(name: Audience)

  /** Both must name the same domain. */
  case ByBoth(uri: ResourceUri, name: Audience)

  def resource: Option[ResourceUri] = this match {
    case ByResource(uri) => Some(uri)
    case ByBoth(uri, _)  => Some(uri)
    case ByAudience(_)   => None
  }

  def audience: Option[Audience] = this match {
    case ByAudience(name) => Some(name)
    case ByBoth(_, name)  => Some(name)
    case ByResource(_)    => None
  }
}

object ExchangeTarget {

  /** None if a request names neither. */
  def from(resource: Option[ResourceUri], audience: Option[Audience]): Option[ExchangeTarget] =
    (resource, audience) match {
      case (Some(r), Some(a)) => Some(ByBoth(r, a))
      case (Some(r), None)    => Some(ByResource(r))
      case (None, Some(a))    => Some(ByAudience(a))
      case (None, None)       => None
    }
}
