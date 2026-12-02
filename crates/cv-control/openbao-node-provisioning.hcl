# Render for one node assignment and credential with cv-control node-pki provision-policy.
# Install the rendered policy using an OpenBao administrator session.

path "sys/mounts" {
  capabilities = ["read"]
}

path "sys/auth" {
  capabilities = ["read"]
}

path "sys/auth/@approle@" {
  capabilities = ["update", "sudo"]
  allowed_parameters = {
    type   = ["approle"]
    config = []
  }
}

path "sys/auth/@cert@" {
  capabilities = ["update", "sudo"]
  allowed_parameters = {
    type   = ["cert"]
    config = []
  }
}

# Enrollment reads the issuer UUID that the administrator pinned on this role.
path "@mount@/roles/@role@" {
  capabilities = ["read"]
}

# The create-only compare prevents the enrollment token from overwriting a retirement fence.
path "sys/policies/acl/@assignment-policy@" {
  capabilities = ["read", "update"]
  allowed_parameters = {
    policy       = [@assignment-acl@]
    cas          = ["-1"]
    cas_required = [true]
  }
}

path "sys/policies/acl/@signing-policy@" {
  capabilities = ["read", "update"]
  allowed_parameters = {
    policy       = [@signing-acl@]
    cas          = ["-1"]
    cas_required = [true]
  }
}

path "auth/@approle@/role/@role@" {
  capabilities = ["create", "update"]
  required_parameters = ["token_policies", "token_no_default_policy", "bind_secret_id"]
  allowed_parameters = {
    token_policies         = ["@assignment-policy@,@signing-policy@"]
    token_no_default_policy = [true]
    bind_secret_id         = [true]
    secret_id_num_uses     = []
    secret_id_ttl          = []
    token_ttl              = []
    token_explicit_max_ttl = []
  }
}

path "auth/@cert@/certs/@role@" {
  capabilities = ["update"]
  required_parameters = ["token_policies", "token_no_default_policy"]
  allowed_parameters = {
    token_policies               = ["@assignment-policy@,@signing-policy@"]
    token_no_default_policy      = [true]
    certificate                  = []
    allowed_common_names         = []
    allowed_dns_sans             = []
    allowed_organizational_units = []
    token_ttl                    = []
    token_max_ttl                = []
  }
}

path "auth/@approle@/role/@role@/role-id" {
  capabilities = ["read"]
}

path "auth/@approle@/role/@role@/secret-id" {
  capabilities = ["update"]
  min_wrapping_ttl = "1s"
  max_wrapping_ttl = "5m"
  allowed_parameters = {
    num_uses = []
  }
}
