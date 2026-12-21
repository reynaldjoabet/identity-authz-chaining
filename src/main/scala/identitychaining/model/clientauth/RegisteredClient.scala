package identitychaining.model.clientauth

import identitychaining.model.*

final case class RegisteredClient(id: ClientId, credential: RegisteredCredential)
