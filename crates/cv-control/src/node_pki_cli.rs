use std::{env, error::Error, path::PathBuf};

use cv_bao::pki_admin::PkiAdmin;
use cv_control::node_pki::{Assignment, Kind};
use secrecy::{ExposeSecret, SecretString};
use uuid::Uuid;

#[derive(clap::Subcommand)]
pub enum Command {
    /// Provision assignment-scoped OpenBao credentials.
    #[command(subcommand)]
    NodePki(Action),
}

#[derive(clap::Args)]
pub struct Target {
    #[arg(long)]
    region: String,
    #[arg(long, value_parser = assignment_id)]
    assignment_id: Uuid,
}

impl Target {
    fn into_assignment(self) -> Result<Assignment, cv_control::node_pki::Error> {
        Assignment::new(self.region, self.assignment_id)
    }
}

#[derive(clap::Args)]
pub struct Enrollment {
    #[command(flatten)]
    target: Target,
    #[arg(long)]
    node: String,
    #[arg(long, value_enum)]
    kind: Kind,
}

#[derive(clap::Subcommand)]
pub enum Action {
    /// Print the OpenBao ACL for one assignment's enrollment.
    ProvisionPolicy {
        #[command(flatten)]
        enrollment: Enrollment,
        #[arg(long, value_parser = assignment_id)]
        instance_id: Uuid,
    },
    /// Pin the signing role to an issuer UUID using an OpenBao administrator token.
    SetupSigningRole {
        #[command(flatten)]
        enrollment: Enrollment,
        #[arg(long, value_parser = assignment_id)]
        instance_id: Uuid,
        /// Trusted issuer UUID for an existing role with a mutable issuer reference.
        #[arg(long, value_parser = assignment_id)]
        issuer_id: Option<Uuid>,
    },
    /// Provision enrollment and print the signing role's public CA certificate.
    Provision {
        #[command(flatten)]
        enrollment: Enrollment,
        #[arg(long, value_parser = assignment_id)]
        instance_id: Uuid,
    },
    /// Write a single-use wrapping token to a new private file and print the AppRole ID.
    Wrap {
        #[command(flatten)]
        enrollment: Enrollment,
        #[arg(long)]
        wrapped_secret_file: PathBuf,
    },
    /// Revoke OpenBao issuance and renewal for the assignment.
    Retire {
        #[command(flatten)]
        target: Target,
    },
}

impl Command {
    pub async fn run(self) -> Result<(), Box<dyn Error>> {
        let Self::NodePki(action) = self;
        if let Action::ProvisionPolicy {
            enrollment,
            instance_id,
        } = action
        {
            let Enrollment { target, node, kind } = enrollment;
            print!(
                "{}",
                target
                    .into_assignment()?
                    .provisioning_policy(&node, instance_id, kind)?
            );
            return Ok(());
        }
        let bao = PkiAdmin::connect(
            env::var("BAO_ADDR")
                .map_err(|_| "BAO_ADDR is required")?
                .parse()?,
            &PathBuf::from(env::var_os("BAO_CACERT").ok_or("BAO_CACERT is required")?),
            SecretString::from(env::var("BAO_TOKEN").map_err(|_| "BAO_TOKEN is required")?),
        )?;
        match action {
            Action::ProvisionPolicy { .. } => {
                unreachable!("policy rendering does not require OpenBao")
            }
            Action::SetupSigningRole {
                enrollment,
                instance_id,
                issuer_id,
            } => {
                let Enrollment { target, node, kind } = enrollment;
                target
                    .into_assignment()?
                    .setup_signing_role(&bao, &node, instance_id, kind, issuer_id)
                    .await?;
            }
            Action::Provision {
                enrollment,
                instance_id,
            } => {
                let Enrollment { target, node, kind } = enrollment;
                let ca = target
                    .into_assignment()?
                    .provision(&bao, &node, instance_id, kind)
                    .await?;
                println!("{}", ca.trim_end());
            }
            Action::Wrap {
                enrollment,
                wrapped_secret_file,
            } => {
                let Enrollment { target, node, kind } = enrollment;
                let wrapped = target.into_assignment()?.wrap(&bao, &node, kind).await?;
                crate::bootstrap::write_wrapping_token(
                    &wrapped_secret_file,
                    wrapped.wrapping_token.expose_secret(),
                )?;
                println!("{}", wrapped.role_id.expose_secret());
            }
            Action::Retire { target } => target.into_assignment()?.retire(&bao).await?,
        }
        Ok(())
    }
}

fn assignment_id(value: &str) -> Result<Uuid, &'static str> {
    Uuid::parse_str(value)
        .ok()
        .filter(|id| !id.is_nil() && cv_iam::resource::valid_uuid(value))
        .ok_or("expected a canonical non-nil UUID")
}
