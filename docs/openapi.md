# OpenAPI Documentation

The API uses [`utoipa`](https://docs.rs/utoipa) and [`utoipa-axum`](https://docs.rs/utoipa-axum) to generate an OpenAPI 3.1 document from route annotations and contract types.

## Viewing the Spec

With the API running locally:

- **OpenAPI JSON**: <http://localhost:3000/doc>
- **Swagger UI**: <http://localhost:3000/ui> (assets load from the jsDelivr CDN, pinned by Subresource Integrity and allowed by the page's own content security policy; a new Swagger UI version needs new `integrity` hashes, and a changed inline script a new hash in `SWAGGER_UI_POLICY`)

Both endpoints are public (no token required).

## Adding a Documented Route

1. Define request and response DTOs in `packages/contracts` with `ToSchema` (see [ADR-004](./adr/004-contracts.md)).
2. Annotate the handler and register it with `routes!`:

   ```rust
   use axum::Json;
   use axum::extract::State;
   use proton_pack_contracts::{DetailsResponse, WidgetDto};
   use proton_pack_middleware::{HttpError, PathParams};
   use utoipa_axum::router::OpenApiRouter;
   use utoipa_axum::routes;

   use crate::config::AppState;

   pub fn router() -> OpenApiRouter<AppState> {
       OpenApiRouter::new().routes(routes!(get))
   }

   #[utoipa::path(
       get,
       path = "/v1/widgets/{widgetId}",
       tag = "widgets",
       params(("widgetId" = String, Path, description = "Widget id")),
       responses(
           (status = OK, body = DetailsResponse<WidgetDto>),
           (status = NOT_FOUND, body = proton_pack_contracts::ErrorResponse)
       )
   )]
   pub async fn get(
       State(state): State<AppState>,
       PathParams(widget_id): PathParams<String>,
   ) -> Result<Json<DetailsResponse<WidgetDto>>, HttpError> {
       let widget = state.widgets.get(&widget_id).await?;
       Ok(Json(DetailsResponse { data: widget.into() }))
   }
   ```

3. Merge the router in `apps/api/src/routes/mod.rs` (`.merge(widgets::router())`) and add a tag to `ApiDoc` in `apps/api/src/routes/docs.rs`.
4. Restart the API and refresh `/ui` to see the new operation.

Routes registered with `routes!` share one handler function per path and method, and `split_for_parts` turns the collected router into the axum `Router` plus the OpenAPI document.

## Health Routes (Reference)

See [`apps/api/src/routes/health.rs`](../apps/api/src/routes/health.rs) for the current example using `HealthResponse` and `RootResponse` from `proton-pack-contracts`.

## Signed Peer Grants

`GET /v1/peer` returns `signedPayload` and `signature`. Verify the signature over the exact
`signedPayload` bytes using the pinned broker key before trusting the peer. The signed
document includes the request nonce, client name, requested country, registered WireGuard public
key and certificate expiry in Unix seconds. A client enforcing an expiry must use the signed
expiry and key, and reject a grant whose challenge, client, key, country or deadline does not match.
