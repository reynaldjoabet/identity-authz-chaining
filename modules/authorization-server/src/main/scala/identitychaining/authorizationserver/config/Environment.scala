package identitychaining.authorizationserver.config

/** The `ENVIRONMENT` setting: whether the values published in `deploy/local` may be used (see [[DeploymentRules]]).
  * Production unless it says otherwise, so a deployment that forgets it is checked.
  */
enum Environment(val value: String) derives CanEqual {
  case Production  extends Environment("production")
  case Development extends Environment("development")
}

object Environment {
  def parse(s: String): Either[String, Environment] =
    values.find(_.value == s).toRight(s"Should be ${values.map(_.value).mkString(" or ")}")
}
