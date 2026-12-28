use crate::*;
use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    extract::{Query, Request, State},
    http::{HeaderMap, header},
    response::Response,
};
use std::{
    collections::HashMap,
    io::{Read, Write},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};

pub async fn bind(addr: SocketAddr, allow_non_loopback: bool) -> Result<tokio::net::TcpListener> {
    if !addr.ip().is_loopback() && !allow_non_loopback {
        return Err(Error::NonLoopback);
    }
    tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|_| Error::StorageUnavailable)
}
pub fn router(supervisor: Arc<Supervisor>) -> Router {
    Router::new().fallback(handle).with_state(supervisor)
}
pub async fn serve(
    listener: tokio::net::TcpListener,
    supervisor: Arc<Supervisor>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    axum::serve(listener, router(supervisor))
        .with_graceful_shutdown(shutdown)
        .await
}
fn header_text<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}
fn accepts(h: &HeaderMap, name: &str, value: &str) -> bool {
    header_text(h, name).is_some_and(|s| {
        s.split(',').any(|p| {
            let mut parts = p.trim().split(';');
            parts.next() == Some(value)
                && !parts.any(|v| {
                    v.trim()
                        .strip_prefix("q=")
                        .and_then(|q| q.parse::<f32>().ok())
                        == Some(0.0)
                })
        })
    })
}
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| Error::StorageUnavailable)?
}
async fn handle(State(s): State<Arc<Supervisor>>, req: Request) -> Response {
    match dispatch(s, req).await {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}
async fn dispatch(s: Arc<Supervisor>, req: Request) -> Result<Response> {
    // Deliberately no access-log middleware: paths, queries, headers and bodies
    // can all contain secrets. Host instrumentation may record method/status only.
    let (parts, body) = req.into_parts();
    if parts.headers.contains_key(header::ORIGIN) {
        return Err(Error::Forbidden);
    }
    let token = header_text(&parts.headers, "authorization")
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or(Error::Unauthorized)?
        .to_owned();
    let method = parts.method.as_str();
    let path = parts.uri.path();
    if method == "GET" && path == "/api/substrate/status" {
        return Ok(Json(blocking(move || s.status(&token)).await?).into_response());
    }
    let Query(query) = Query::<HashMap<String, String>>::try_from_uri(&parts.uri)
        .map_err(|_| Error::InvalidRequest)?;
    if let Some(tail) = path.strip_prefix("/api/rbq/") {
        let (id, suffix) = tail.split_once('/').map_or((tail, ""), |(id, s)| (id, s));
        s.authorize(&token, id, method == "PUT")?;
        let id = id.to_owned();
        let suffix = suffix.to_owned();
        let method = method.to_owned();
        let expected = header_text(&parts.headers, CONTENT_SHA256_HEADER).map(str::to_owned);
        let encoding = header_text(&parts.headers, "content-encoding")
            .unwrap_or("identity")
            .to_owned();
        let bytes = if method == "PUT" {
            read_body(body, &encoding, MAX_OBJECT_BYTES).await?
        } else {
            Vec::new()
        };
        return blocking(move|| {
            if method=="PUT" {
                let key=suffix.strip_prefix("objects/").ok_or(Error::NotFound)?;
                if expected.is_some_and(|d| d!=hash(&bytes)) {return Err(Error::DigestMismatch);}
                let result=s.append(&id,key,&bytes)?;
                let status=if result["created"]==true {StatusCode::CREATED} else {StatusCode::OK};
                return Ok((status,Json(result)).into_response());
            }
            if method!="GET" {return Err(Error::NotFound);}
            let inner=s.inner.lock().map_err(|_|Error::StorageUnavailable)?;
            let r=inner.replicas.get(&id).ok_or(Error::NotFound)?;
            if suffix.is_empty() {
                return Ok(Json(json!({"schema":SCHEMA,"repository_id":id,"private":true,
                    "endpoint":format!("/api/rbq/{id}"),"capabilities":{"read":true,"append":!is_observe_only(&r.instance)},
                    "limits":{"object_bytes":MAX_OBJECT_BYTES,"key_bytes":MAX_KEY_BYTES,"segment_bytes":MAX_SEGMENT_BYTES,"list_limit_max":LIST_LIMIT_MAX}})).into_response());
            }
            if suffix=="objects" {
                let prefix=query.get("prefix").map(String::as_str).unwrap_or(""); validate_prefix(prefix)?;
                let after=query.get("after"); if let Some(a)=after {ObjectKey::parse(a)?;}
                let limit=query.get("limit").map(|v|v.parse::<usize>().map_err(|_|Error::InvalidRequest)).transpose()?.unwrap_or(LIST_LIMIT_DEFAULT);
                if !(1..=LIST_LIMIT_MAX).contains(&limit) {return Err(Error::InvalidRequest);}
                let mut objects=Vec::new();
                for meta in r.instance.store.list_prefix(prefix,0)?.into_iter().filter(|m|after.is_none_or(|a|m.key>*a)).take(limit+1) {
                    if meta.size>MAX_OBJECT_BYTES as u64 {return Err(Error::TooLarge);}
                    let bytes=r.instance.store.get(&ObjectKey::parse(&meta.key)?)?;
                    objects.push(json!({"key":meta.key,"sha256":hash(&bytes),"size_bytes":bytes.len(),"created_at":meta.last_modified}));
                }
                let next=if objects.len()>limit {objects.pop();objects.last().map(|v|v["key"].clone())} else {None};
                return Ok(Json(json!({"objects":objects,"next_after":next})).into_response());
            }
            if let Some(key)=suffix.strip_prefix("objects/") {
                let key=ObjectKey::parse(key)?;
                if r.instance.store.head(&key)?.size>MAX_OBJECT_BYTES as u64 {return Err(Error::TooLarge);}
                let bytes=r.instance.store.get(&key)?;
                return Ok(([(header::CONTENT_TYPE,"application/octet-stream"),(axum::http::HeaderName::from_static(CONTENT_SHA256_HEADER),hash(&bytes).as_str())],bytes).into_response());
            }
            Err(Error::NotFound)
        }).await;
    }
    let topic = path
        .strip_prefix("/api/substrate/topics/")
        .and_then(|p| p.strip_suffix("/events"))
        .ok_or(Error::NotFound)?
        .to_owned();
    if !chain::valid_topic(&topic) {
        return Err(Error::InvalidRequest);
    }
    let id = if let Some(id) = header_text(&parts.headers, "x-rbq-instance") {
        id.to_owned()
    } else {
        let ids = s.allowed_instances(&token)?;
        if ids.len() != 1 {
            return Err(Error::InvalidRequest);
        }
        ids.into_iter().next().unwrap()
    };
    s.authorize(&token, &id, method == "POST")?;
    if method == "POST" {
        let encoding = header_text(&parts.headers, "content-encoding").unwrap_or("identity");
        let bytes = read_body(body, encoding, MAX_OBJECT_BYTES).await?;
        let is_cbor = header_text(&parts.headers, "content-type") == Some("application/cbor");
        return blocking(move || {
            let value = if is_cbor {
                chain::decode_cbor(&bytes)?
            } else {
                serde_json::from_slice(&bytes).map_err(|_| Error::InvalidEntry)?
            };
            let entry: Entry = serde_json::from_value(value).map_err(|_| Error::InvalidEntry)?;
            if entry.topic != topic {
                return Err(Error::InvalidEntry);
            }
            entry.verify()?;
            let bytes = canonical(&entry.value())?;
            let result = s.append(&id, &entry_key(&entry), &bytes)?;
            Ok((
                if result["created"] == true {
                    StatusCode::CREATED
                } else {
                    StatusCode::OK
                },
                Json(result),
            )
                .into_response())
        })
        .await;
    }
    if method != "GET" {
        return Err(Error::NotFound);
    }
    let since = query
        .get("since")
        .map(String::as_str)
        .or_else(|| header_text(&parts.headers, "last-event-id"))
        .map(str::to_owned);
    // Validate before sending a 200, including the repository and cursor epoch.
    s.events(&id, &topic, since.as_deref())?;
    let initial_cursor = since.clone().unwrap_or_else(|| s.cursor(&id, &topic, 0));
    let binary = accepts(&parts.headers, "accept", "application/cbor-seq");
    let zstd = binary && accepts(&parts.headers, "accept-encoding", "zstd");
    let gzip = !binary && accepts(&parts.headers, "accept-encoding", "gzip");
    let stream = async_stream::try_stream! {
        let mut cursor=since;
        let mut interval=tokio::time::interval(Duration::from_millis(100));
        let mut idle=0;
        loop {
            interval.tick().await;
            let (entries,end)=s.events(&id,&topic,cursor.as_deref()).map_err(std::io::Error::other)?;
            if entries.is_empty() {
                idle+=1;
                if idle < 150 || binary {continue;}
            }
            idle=0;
            let mut out=Vec::new();
            if entries.is_empty() {out.extend_from_slice(b": keepalive\n\n");}
            for (i,e) in entries.iter().enumerate() {
                if binary {out.extend(chain::cbor(&e.value()).map_err(std::io::Error::other)?);} else {
                    let n=end-entries.len()+i+1;
                    let json=canonical(&e.value()).map_err(std::io::Error::other)?;
                    let json=String::from_utf8(json).expect("JSON UTF8");
                    out.extend_from_slice(format!("id: {}\nevent: entry\ndata: {}\n\n",s.cursor(&id,&topic,n),json).as_bytes());
                }
            }
            cursor=Some(s.cursor(&id,&topic,end));
            // Concatenated independent frames/members, flushed at each batch.
            // No credential or other secret is admitted to this stream.
            let out=if zstd {zstd::stream::encode_all(out.as_slice(),3)?} else if gzip {
                let mut encoder=flate2::write::GzEncoder::new(Vec::new(),flate2::Compression::fast()); encoder.write_all(&out)?; encoder.finish()?
            } else {out};
            yield Bytes::from(out);
        }
    };
    fn typed<S: futures_core::Stream<Item = std::io::Result<Bytes>>>(s: S) -> S {
        s
    }
    let mut response = Response::new(Body::from_stream(typed(stream)));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static(if binary {
            "application/cbor-seq"
        } else {
            "text/event-stream"
        }),
    );
    response.headers_mut().insert(
        "x-substrate-cursor",
        initial_cursor.parse().map_err(|_| Error::InvalidRequest)?,
    );
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response.headers_mut().insert(
        header::VARY,
        axum::http::HeaderValue::from_static("Accept, Accept-Encoding"),
    );
    if zstd || gzip {
        response.headers_mut().insert(
            header::CONTENT_ENCODING,
            axum::http::HeaderValue::from_static(if zstd { "zstd" } else { "gzip" }),
        );
    }
    Ok(response)
}
async fn read_body(body: Body, encoding: &str, limit: usize) -> Result<Vec<u8>> {
    let bytes = to_bytes(body, limit).await.map_err(|_| Error::TooLarge)?;
    let mut out = Vec::new();
    match encoding {
        "identity" => return Ok(bytes.to_vec()),
        "zstd" => {
            let mut decoder =
                zstd::stream::read::Decoder::new(bytes.as_ref()).map_err(|_| Error::Encoding)?;
            decoder.window_log_max(23).map_err(|_| Error::Encoding)?;
            decoder
                .take(limit as u64 + 1)
                .read_to_end(&mut out)
                .map_err(|_| Error::Encoding)?;
        }
        "gzip" => {
            flate2::read::MultiGzDecoder::new(bytes.as_ref())
                .take(limit as u64 + 1)
                .read_to_end(&mut out)
                .map_err(|_| Error::Encoding)?;
        }
        _ => return Err(Error::UnsupportedEncoding),
    }
    if out.len() > limit {
        return Err(Error::TooLarge);
    }
    Ok(out)
}
