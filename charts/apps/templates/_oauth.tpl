{{/* Endpoint URLs appear verbatim in the Application. Refuse userinfo, query
     strings and fragments without ever returning the proposed value in errors. */}}
{{- define "apps.validateOAuthEndpoint" -}}
{{- if or (not (kindIs "string" .value)) (not (regexMatch "^https://[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?(/[^[:space:]?#\\\\]*)?$" .value)) -}}
  {{- fail (printf "%s must be an HTTPS URL without credentials, query or fragment" .field) -}}
{{- end -}}
{{- end -}}

{{/* App-of-apps values and rollout checksums are public to Application readers.
     Keep both on the same typed allowlist. Never discard an unknown admission rule. */}}
{{- define "apps.publicOAuth" -}}
{{- $name := .name -}}
{{- $raw := .config -}}
{{- if kindIs "invalid" $raw -}}
  {{- $raw = dict -}}
{{- end -}}
{{- if not (kindIs "map" $raw) -}}
  {{- fail (printf "%s must be a map" $name) -}}
{{- end -}}
{{- $strings := list "client_id" "login_service" "username_claim" "auth_state_groups_key" -}}
{{- $urls := list "authorize_url" "token_url" "userdata_url" -}}
{{- $lists := list "scope" "allowed_scopes" "allowed_groups" "allowed_users" -}}
{{- $bools := list "allow_all" "allow_existing_users" "enable_pkce" "basic_auth" "enable_auth_state" "manage_groups" "refresh_pre_spawn" "refresh_pre_stop" "userdata_from_id_token" "validate_server_cert" -}}
{{- if eq $name "GitHubOAuth" -}}
  {{- $urls = concat $urls (list "github_url" "github_api") -}}
  {{- $lists = append $lists "allowed_organizations" -}}
  {{- $bools = append $bools "populate_teams_in_auth_state" -}}
{{- else -}}
  {{- $strings = append $strings "claim_groups_key" -}}
  {{- $bools = append $bools "tls_verify" -}}
{{- end -}}
{{- $public := dict -}}
{{- range $key, $value := (omit $raw "client_secret") -}}
  {{- $field := printf "%s.%s" $name $key -}}
  {{- if has $key $strings -}}
    {{- if or (not (kindIs "string" $value)) (not (trim $value)) -}}
      {{- fail (printf "%s must be a non-empty string" $field) -}}
    {{- end -}}
  {{- else if has $key $urls -}}
    {{- include "apps.validateOAuthEndpoint" (dict "field" $field "value" $value) -}}
  {{- else if has $key $bools -}}
    {{- if not (kindIs "bool" $value) -}}
      {{- fail (printf "%s must be a boolean" $field) -}}
    {{- end -}}
    {{- if and (has $key (list "validate_server_cert" "tls_verify")) (not $value) -}}
      {{- fail (printf "%s must be true" $field) -}}
    {{- end -}}
  {{- else if has $key $lists -}}
    {{- if not (kindIs "slice" $value) -}}
      {{- fail (printf "%s must be a list of strings" $field) -}}
    {{- end -}}
    {{- range $entry := $value -}}
      {{- if or (not (kindIs "string" $entry)) (not (trim $entry)) -}}
        {{- fail (printf "%s entries must be non-empty strings" $field) -}}
      {{- end -}}
    {{- end -}}
  {{- else if eq $key "auth_refresh_age" -}}
    {{- if or (not (has (kindOf $value) (list "int" "int64" "float64"))) (not (regexMatch "^[0-9]+$" (toString $value))) -}}
      {{- fail (printf "%s must be a non-negative integer" $field) -}}
    {{- end -}}
  {{- else if eq $key "userdata_token_method" -}}
    {{- if or (not (kindIs "string" $value)) (ne $value "header") -}}
      {{- fail (printf "%s must be header" $field) -}}
    {{- end -}}
  {{- else -}}
    {{- fail (printf "%s is not a supported public OAuth field" $field) -}}
  {{- end -}}
  {{- $_ := set $public $key $value -}}
{{- end -}}
{{- toJson $public -}}
{{- end -}}
