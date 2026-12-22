package identitychaining.postgres

/** A stored registration that breaks a rule of its type, such as an issuer that is not an https URL. Someone has to
  * correct the row, so it fails the request instead of counting as "not found".
  */
private[identitychaining] final class UnreadableRow(message: String) extends RuntimeException(message)
