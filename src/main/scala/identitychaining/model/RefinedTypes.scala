package identitychaining.model

import com.nimbusds.jose.JWSAlgorithm
import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*
import scala.concurrent.duration.{FiniteDuration, TimeUnit}

// All of these are subtypes of String, Int, FiniteDuration or Set, so they can be used as one without `.value`. The
// reverse needs a check, and no refined type can be used as another. Credentials are not here: see Credentials.scala.

/** The issuer identifier of an AS (RFC 8414 section 2). Compared to `iss` and `aud` by simple string comparison, so it
  * is kept exactly as written.
  */
type IssuerId = IssuerId.T
object IssuerId extends RefinedSubtype[String, IssuerUrlConstraint] {
  given CanEqual[T, T] = CanEqual.derived
}

/** An https URL, e.g. a token endpoint or a JWK Set URL. */
type HttpsUrl = HttpsUrl.T
object HttpsUrl extends RefinedSubtype[String, HttpsUrlConstraint] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A resource indicator (RFC 8707): the `resource` parameter of a token request. */
type ResourceUri = ResourceUri.T
object ResourceUri extends RefinedSubtype[String, ResourceUriConstraint] {
  given CanEqual[T, T] = CanEqual.derived
}

/** The `audience` parameter of a token exchange request (RFC 8693 section 2.1): a logical name of the target, not
  * necessarily a URI.
  */
type Audience = Audience.T
object Audience extends RefinedSubtype[String, Not[Blank]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A token type identifier (RFC 8693 section 3), such as `urn:ietf:params:oauth:token-type:access_token`. */
type TokenTypeId = TokenTypeId.T
object TokenTypeId extends RefinedSubtype[String, ResourceUriConstraint] {
  given CanEqual[T, T] = CanEqual.derived

  val Jwt: TokenTypeId         = assume(identitychaining.IdentityChaining.JwtTokenType)
  val AccessToken: TokenTypeId = assume(identitychaining.IdentityChaining.AccessTokenType)
  val IdToken: TokenTypeId     = assume(identitychaining.IdentityChaining.IdTokenType)
}

/** A `sub`: who the user is, as one domain knows them. Opaque, compared case-sensitively. */
type Subject = Subject.T
object Subject extends RefinedSubtype[String, Not[Blank]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** An OAuth client identifier (RFC 6749 section 2.2). */
type ClientId = ClientId.T
object ClientId extends RefinedSubtype[String, Not[Blank]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** A `jti`: unique per issuer. */
type JwtId = JwtId.T
object JwtId extends RefinedSubtype[String, MinLength[1]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** The local name of another trust domain, as this AS knows it: a partner domain B at the AS of A, a trusted domain A
  * at the AS of B. It has no `/`, because a subject can be namespaced as `<domain>/<sub>`: with the first `/` always
  * ending the domain, two users never share a name.
  */
type DomainId = DomainId.T
object DomainId extends RefinedSubtype[String, Not[Blank] & DescribedAs[Match["[^/]+"], "Should not contain a slash"]] {
  given CanEqual[T, T] = CanEqual.derived
}

/** The name of a claim that claims transcription (RFC 10092 section 2.5) may copy from one token to another.
  *
  * The claims that say what a token is, whom it is for and how long it lives are excluded by the type: the AS that
  * signs the token sets them itself, so a copied claim can never replace them.
  */
type ExtraClaimName = ExtraClaimName.T
object ExtraClaimName
    extends RefinedSubtype[
      String,
      Not[Blank] &
        DescribedAs[
          Not[In[("iss", "sub", "aud", "exp", "nbf", "iat", "jti", "scope", "client_id", "cnf", "act", "may_act")]],
          "Should not name a claim the issuing AS sets itself"
        ]
    ] {
  given CanEqual[T, T] = CanEqual.derived
}

/** One OAuth scope, such as `tickets:read`. RFC 6749 section 3.3 calls it a `scope-token`:
  * `1*( %x21 / %x23-5B / %x5D-7E )`. The `scope` parameter and claim hold a set of them, separated by spaces.
  */
type Scope = Scope.T
object Scope extends RefinedSubtype[String, Match["[\\x21\\x23-\\x5B\\x5D-\\x7E]+"]] {
  given CanEqual[T, T] = CanEqual.derived

  /** A space-separated scope string. It must name at least one scope (RFC 6749 section 3.3), so that an empty string is
    * never mistaken for "no scope was specified".
    */
  def parse(scope: String): Either[String, Set[Scope]] =
    scope.split(' ').iterator.filter(_.nonEmpty).toList match {
      case Nil    => Left("Should name at least one scope")
      case tokens =>
        tokens
          .foldRight[Either[String, List[Scope]]](Right(Nil)) { (t, acc) =>
            for { s <- either(t); ss <- acc } yield s :: ss
          }
          .map(_.toSet)
    }

  def render(scopes: Set[Scope]): String =
    scopes.toList.sorted[String].mkString(" ")
}

/** A positive byte count. */
type ByteLimit = ByteLimit.T
object ByteLimit extends RefinedSubtype[Int, Positive] {
  given CanEqual[T, T] = CanEqual.derived
}

// Iron checks only literals while compiling, and `30.seconds` is a method call. So the duration types take the length
// and the unit apart, `PositiveDuration(30, SECONDS)`, and check the length while compiling. A duration known only at
// run time, e.g. read from a config file, goes through `either`, so a bad setting fails at start-up.

/** A duration longer than zero, e.g. a timeout or a lifetime. */
type PositiveDuration = PositiveDuration.T
object PositiveDuration extends RefinedSubtype[FiniteDuration, PositiveDurationConstraint] {

  /** `PositiveDuration(30, SECONDS)`; `PositiveDuration(0, SECONDS)` does not compile. The length must be a literal. */
  inline def apply(inline length: Long, unit: TimeUnit): PositiveDuration =
    inline if (length > 0L) assume(FiniteDuration(length, unit))
    else compiletime.error("Should be longer than zero; use PositiveDuration.either for a value known only at run time")
}

/** A duration of zero or more, e.g. a clock skew or a cache lifetime, where zero turns it off. */
type NonNegativeDuration = NonNegativeDuration.T
object NonNegativeDuration extends RefinedSubtype[FiniteDuration, NonNegativeDurationConstraint] {

  /** `NonNegativeDuration(30, SECONDS)`; `NonNegativeDuration(-1, SECONDS)` does not compile. The length must be a
    * literal.
    */
  inline def apply(inline length: Long, unit: TimeUnit): NonNegativeDuration =
    inline if (length >= 0L) assume(FiniteDuration(length, unit))
    else compiletime.error("Should not be negative; use NonNegativeDuration.either for a value known only at run time")
}

/** The signing algorithms an AS accepts on a JWT from another party: at least one, all of them public-key. */
type AllowedAlgorithms = AllowedAlgorithms.T
object AllowedAlgorithms extends RefinedSubtype[Set[JWSAlgorithm], AsymmetricAlgorithmsConstraint] {

  /** The RS, PS and ES families. */
  val Asymmetric: Set[JWSAlgorithm] = Set(
    JWSAlgorithm.ES256,
    JWSAlgorithm.ES384,
    JWSAlgorithm.ES512,
    JWSAlgorithm.RS256,
    JWSAlgorithm.RS384,
    JWSAlgorithm.RS512,
    JWSAlgorithm.PS256,
    JWSAlgorithm.PS384,
    JWSAlgorithm.PS512
  )

  /** Every one of [[Asymmetric]], which meets the constraint by definition (a test checks it). */
  val all: AllowedAlgorithms = assume(Asymmetric)
}
