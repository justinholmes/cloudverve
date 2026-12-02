use crate::{AuthorizationContext, ImportPair, MultipartUpload};

use super::*;

#[derive(Clone, Copy)]
pub enum BucketNamespace<'a> {
    Project(&'a str),
    Global,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct BucketOwnership {
    pub name: String,
    pub project: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct UploadRecord {
    pub id: String,
    pub bucket: String,
    pub object: String,
    pub initiator: String,
}

#[derive(Clone, Copy)]
pub enum UploadAction {
    Abort,
    Complete,
    ListParts,
    UploadPart,
}

impl<S: MetaStore + ?Sized> IamRepo<S> {
    /// Compose a bucket reservation with creation of its service metadata.
    pub async fn plan_reserve_bucket(
        &self,
        principal: &Principal,
        namespace: BucketNamespace<'_>,
        name: ResourceName<'_>,
    ) -> Result<IamMutation<BucketOwnership>> {
        let project = name
            .project()
            .filter(|_| name.kind() == ResourceKind::Bucket)
            .ok_or_else(|| invalid_argument("invalid bucket name"))?;
        if matches!(namespace, BucketNamespace::Project(owner) if owner != project) {
            return Err(invalid_argument("invalid bucket namespace"));
        }
        let parent = name
            .policy_ancestors()
            .next()
            .expect("bucket has a project");
        let compares = self
            .require_permissions(
                principal,
                parent,
                &["storage:buckets.create"],
                Default::default(),
            )
            .await?;
        let key = bucket_key(
            namespace,
            name.as_str().rsplit('/').next().unwrap_or_default(),
        )?;
        let result = BucketOwnership {
            name: name.as_str().into(),
            project: project.into(),
        };
        self.plan_new_resource(key, result, compares).await
    }

    /// Resolve the stored owning project before evaluating a bucket permission.
    pub async fn authorize_bucket(
        &self,
        principal: &Principal,
        namespace: BucketNamespace<'_>,
        bucket: &str,
        wanted: &[&str],
    ) -> Result<(BucketOwnership, Vec<Compare>)> {
        let (owner, compare) = self.bucket_owner(namespace, bucket).await?;
        let resource = ResourceName::parse(&owner.name).map_err(invalid_argument)?;
        let mut compares = self
            .require_permissions(principal, resource, wanted, Default::default())
            .await?;
        compares.push(compare);
        Ok((owner, compares))
    }

    pub async fn plan_start_upload(
        &self,
        principal: &Principal,
        namespace: BucketNamespace<'_>,
        bucket: &str,
        object: &str,
        id: &str,
    ) -> Result<IamMutation<UploadRecord>> {
        let (owner, compares) = self
            .authorize_bucket(
                principal,
                namespace,
                bucket,
                &["storage:multipart-uploads.create", "storage:objects.create"],
            )
            .await?;
        let key = upload_key(&owner.name, id)?;
        let record = UploadRecord {
            id: id.into(),
            bucket: owner.name,
            object: object.into(),
            initiator: principal.stable_identity(),
        };
        self.plan_new_resource(key, record, compares).await
    }

    pub async fn authorize_upload(
        &self,
        principal: &Principal,
        namespace: BucketNamespace<'_>,
        bucket: &str,
        object: &str,
        id: &str,
        action: UploadAction,
    ) -> Result<Vec<Compare>> {
        let (owner, compare) = self.bucket_owner(namespace, bucket).await?;
        let entry = self
            .store
            .get(&upload_key(&owner.name, id)?)
            .await?
            .ok_or_else(|| IamError::NotFound("upload not found".into()))?;
        let record: UploadRecord = serde_json::from_slice(&entry.value)?;
        let upload = MultipartUpload {
            initiator: &record.initiator,
            bucket: &record.bucket,
            object: &record.object,
            id: &record.id,
        };
        let wanted: &[&str] = match action {
            UploadAction::Abort => &["storage:multipart-uploads.abort"],
            UploadAction::Complete => &[
                "storage:multipart-uploads.complete",
                "storage:objects.create",
            ],
            UploadAction::ListParts => &["storage:multipart-uploads.list-parts"],
            UploadAction::UploadPart => &["storage:multipart-uploads.upload-part"],
        };
        let resource = ResourceName::parse(&owner.name).map_err(invalid_argument)?;
        let mut compares = self
            .require_permissions(
                principal,
                resource,
                wanted,
                AuthorizationContext::Multipart {
                    upload: &upload,
                    object,
                    id,
                },
            )
            .await?;
        compares.extend([compare, Compare::ModRevision(entry.key, entry.mod_revision)]);
        Ok(compares)
    }

    async fn bucket_owner(
        &self,
        namespace: BucketNamespace<'_>,
        name: &str,
    ) -> Result<(BucketOwnership, Compare)> {
        let entry = self
            .store
            .get(&bucket_key(namespace, name)?)
            .await?
            .ok_or_else(|| IamError::NotFound("bucket not found".into()))?;
        Ok((
            serde_json::from_slice(&entry.value)?,
            Compare::ModRevision(entry.key, entry.mod_revision),
        ))
    }

    /// Store a key's canonical IAM resource atomically with its KMS metadata.
    pub async fn plan_register_key(
        &self,
        principal: &Principal,
        key: ResourceName<'_>,
    ) -> Result<IamMutation<String>> {
        if key.kind() != ResourceKind::Key {
            return Err(invalid_argument("invalid key name"));
        }
        let epoch = self.iam_epoch().await?;
        let parent = key.policy_ancestors().last().expect("key has a key ring");
        let authorization = self
            .require_permissions(principal, parent, &["kms:keys.create"], Default::default())
            .await?;
        let plan = self
            .plan_new_resource(key_record(key.as_str()), key.as_str().into(), vec![])
            .await?;
        let mut plan = epoch.fence_mutation(plan)?;
        plan.fence_authorization(&authorization)?;
        Ok(plan)
    }

    pub(super) async fn import_target_entry(&self, pair: &ImportPair) -> Result<KeyValue> {
        self.store
            .get(&key_record(&pair.key))
            .await?
            .ok_or_else(|| IamError::NotFound("import target key not found".into()))
    }

    async fn import_target_precondition(&self, pair: &ImportPair) -> Result<Compare> {
        let entry = self.import_target_entry(pair).await?;
        Ok(Compare::ModRevision(entry.key, entry.mod_revision))
    }

    pub async fn plan_create_import_job(
        &self,
        principal: &Principal,
        pair: ImportPair,
    ) -> Result<IamMutation<ImportPair>> {
        let job = ResourceName::parse(&pair.job).map_err(invalid_argument)?;
        if !pair.valid_at(job.project()) {
            return Err(invalid_argument("invalid import job and target key pair"));
        }
        let mut compares = self
            .require_permissions(
                principal,
                job,
                &["kms:import-jobs.create"],
                AuthorizationContext::Import { pair: &pair },
            )
            .await?;
        compares.push(self.import_target_precondition(&pair).await?);
        self.plan_new_resource(import_job_record(&pair.job), pair, compares)
            .await
    }

    pub async fn get_import_job(
        &self,
        principal: &Principal,
        job: ResourceName<'_>,
    ) -> Result<ImportPair> {
        if job.kind() != ResourceKind::ImportJob {
            return Err(invalid_argument("invalid import job name"));
        }
        let entry = self
            .store
            .get(&import_job_record(job.as_str()))
            .await?
            .ok_or_else(|| IamError::NotFound("import job not found".into()))?;
        let recorded: ImportPair = serde_json::from_slice(&entry.value)?;
        self.require_permissions(
            principal,
            job,
            &["kms:import-jobs.get"],
            AuthorizationContext::Import { pair: &recorded },
        )
        .await?;
        Ok(recorded)
    }

    pub async fn authorize_key_import(
        &self,
        principal: &Principal,
        pair: &ImportPair,
    ) -> Result<Vec<Compare>> {
        let key = ResourceName::parse(&pair.key).map_err(invalid_argument)?;
        if !pair.valid_at(key.project()) {
            return Err(invalid_argument("invalid import job and target key pair"));
        }
        let entry = self
            .store
            .get(&import_job_record(&pair.job))
            .await?
            .ok_or_else(|| IamError::NotFound("import job not found".into()))?;
        let recorded: ImportPair = serde_json::from_slice(&entry.value)?;
        if recorded != *pair {
            return Err(IamError::PermissionDenied("Permission denied".into()));
        }
        let mut compares = self
            .require_permissions(
                principal,
                key,
                &["kms:keys.import"],
                AuthorizationContext::Import { pair: &recorded },
            )
            .await?;
        compares.extend([
            Compare::ModRevision(entry.key, entry.mod_revision),
            self.import_target_precondition(pair).await?,
        ]);
        Ok(compares)
    }

    async fn require_permissions(
        &self,
        principal: &Principal,
        target: ResourceName<'_>,
        wanted: &[&str],
        context: AuthorizationContext<'_>,
    ) -> Result<Vec<Compare>> {
        let (grants, compares) = self.authorize(principal, target, wanted, context).await?;
        if wanted
            .iter()
            .any(|permission| !grants.contains(*permission))
        {
            return Err(IamError::PermissionDenied("Permission denied".into()));
        }
        if let Some(project) = target.project() {
            self.require_project(project).await?;
        }
        Ok(compares)
    }

    async fn plan_new_resource<T: Serialize>(
        &self,
        key: Vec<u8>,
        result: T,
        mut compares: Vec<Compare>,
    ) -> Result<IamMutation<T>> {
        if self.store.get(&key).await?.is_some() {
            return Err(IamError::AlreadyExists("resource name is reserved".into()));
        }
        compares.push(Compare::Missing(key.clone()));
        Ok(IamMutation {
            compares,
            ops: vec![put(key, &result)?],
            result,
        })
    }
}

fn bucket_key(namespace: BucketNamespace<'_>, name: &str) -> Result<Vec<u8>> {
    if !valid_id(name) {
        return Err(invalid_argument("invalid bucket name"));
    }
    match namespace {
        BucketNamespace::Project(project) if valid_project_id(project) => {
            Ok(format!("/iam/buckets/projects/{project}/{name}").into_bytes())
        }
        BucketNamespace::Project(_) => Err(invalid_argument("invalid bucket namespace")),
        BucketNamespace::Global => Ok(format!("/iam/buckets/global/{name}").into_bytes()),
    }
}

fn upload_key(bucket: &str, id: &str) -> Result<Vec<u8>> {
    if id.is_empty() {
        return Err(invalid_argument("invalid upload ID"));
    }
    Ok(format!("/iam/uploads/{bucket}/{}", URL_SAFE_NO_PAD.encode(id)).into_bytes())
}

fn key_record(name: &str) -> Vec<u8> {
    format!("/iam/kms-keys/{name}").into_bytes()
}
fn import_job_record(name: &str) -> Vec<u8> {
    format!("/iam/kms-import-jobs/{name}").into_bytes()
}
