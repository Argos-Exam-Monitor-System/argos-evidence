use crate::config::Config;
use axum::body::Bytes;
use base64::Engine;
use md5::{Digest, Md5};
use rusty_s3::{
    Bucket, Credentials, S3Action, UrlStyle,
    actions::{CompleteMultipartUploadResponse, CreateMultipartUpload},
};
use std::time::Duration;

pub enum PutError {
    Exists,
    Unavailable,
    Uncertain,
}

pub struct Storage {
    client: reqwest::Client,
    bucket: Bucket,
    credentials: Credentials,
}

impl Storage {
    pub fn new(client: reqwest::Client, config: &Config) -> Result<Self, rusty_s3::BucketError> {
        Ok(Self {
            client,
            bucket: Bucket::new(
                config.minio_endpoint.clone(),
                UrlStyle::Path,
                config.minio_bucket.clone(),
                "us-east-1",
            )?,
            credentials: Credentials::new(
                config.minio_access_key.clone(),
                config.minio_secret_key.clone(),
            ),
        })
    }

    pub async fn put(&self, key: &str, hash: &str, body: Bytes) -> Result<(), PutError> {
        // No MinIO da infra, PUT condicional de chave nova retorna 404.
        // Usar a finalização multipart condicional validada na T08/T48.
        let content_md5 = base64::engine::general_purpose::STANDARD.encode(Md5::digest(&body));
        let mut create = self
            .bucket
            .create_multipart_upload(Some(&self.credentials), key);
        create.headers_mut().insert("x-amz-meta-sha256", hash);
        let response = self
            .client
            .post(create.sign(Duration::from_secs(30)))
            .header("content-type", "image/jpeg")
            .header("x-amz-meta-sha256", hash)
            .send()
            .await
            .map_err(|_| PutError::Unavailable)?;
        if !response.status().is_success() {
            return Err(PutError::Unavailable);
        }
        let response = read_small(response)
            .await
            .map_err(|_| PutError::Unavailable)?;
        let created =
            CreateMultipartUpload::parse_response(&response).map_err(|_| PutError::Unavailable)?;
        let upload_id = created.upload_id();
        // Uma parte final pode ter menos de 5 MiB; a imagem inteira tem no máximo 2 MB.
        let mut part = self
            .bucket
            .upload_part(Some(&self.credentials), key, 1, upload_id);
        part.headers_mut()
            .insert("content-md5", content_md5.as_str());
        let response = self
            .client
            .put(part.sign(Duration::from_secs(30)))
            .header("content-md5", content_md5.as_str())
            .body(body)
            .send()
            .await
            .map_err(|_| PutError::Unavailable)?;
        if !response.status().is_success() {
            return Err(PutError::Unavailable);
        }
        let etag = response
            .headers()
            .get("etag")
            .and_then(|value| value.to_str().ok())
            .ok_or(PutError::Unavailable)?
            .to_owned();
        let mut complete = self.bucket.complete_multipart_upload(
            Some(&self.credentials),
            key,
            upload_id,
            std::iter::once(etag.as_str()),
        );
        complete.headers_mut().insert("if-none-match", "*");
        let url = complete.sign(Duration::from_secs(30));
        let completion = complete.body();
        // URLs assinadas e respostas S3 nunca vão aos logs.
        let response = self
            .client
            .post(url)
            .header("if-none-match", "*")
            .header("content-type", "application/xml")
            .body(completion)
            .send()
            .await;
        match response {
            Ok(response) if response.status().is_success() => {
                // S3 pode retornar HTTP 200 com erro no XML: conferir também o corpo.
                let body = read_small(response)
                    .await
                    .map_err(|_| PutError::Uncertain)?;
                CompleteMultipartUploadResponse::parse(&body).map_err(|_| PutError::Uncertain)?;
                Ok(())
            }
            Ok(response) if response.status() == reqwest::StatusCode::PRECONDITION_FAILED => {
                Err(PutError::Exists)
            }
            Ok(response)
                if response.status().is_client_error()
                    && response.status() != reqwest::StatusCode::CONFLICT =>
            {
                // Somente status; respostas S3 podem conter URLs assinadas e assinaturas.
                tracing::warn!(
                    dependency = "minio",
                    status = response.status().as_u16(),
                    "Gravação recusada pelo armazenamento"
                );
                Err(PutError::Unavailable)
            }
            Err(error) if error.is_connect() => Err(PutError::Unavailable),
            _ => Err(PutError::Uncertain),
        }
    }

    pub async fn healthy(&self) -> bool {
        // GET ?location usa a permissão GetBucketLocation já concedida, sem leitura/listagem de objetos.
        let mut action = self.bucket.get_object(Some(&self.credentials), "");
        action.query_mut().insert("location", "");
        self.client
            .get(action.sign(Duration::from_secs(30)))
            .send()
            .await
            .is_ok_and(|response| response.status().is_success())
    }
}

async fn read_small(mut response: reqwest::Response) -> Result<String, ()> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
        if body.len() + chunk.len() > 65_536 {
            return Err(());
        }
        body.extend_from_slice(&chunk);
    }
    String::from_utf8(body).map_err(|_| ())
}
