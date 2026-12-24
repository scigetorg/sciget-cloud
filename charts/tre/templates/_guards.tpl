{{- define "tre.sopsGuard" -}}
{{- if .Values.sops -}}
{{- fail "SOPS-encrypted values file was not decrypted by helm-secrets before rendering charts/tre!" -}}
{{- end -}}
{{- end -}}

{{- define "tre.requirePinned" -}}
{{- if not (regexMatch "^[^\\s@]+@sha256:[a-f0-9]{64}$" (toString .image)) -}}
{{- fail (printf "charts/tre: %s must be pinned by a full @sha256:<64-hex> digest (got %q)" .name (toString .image)) -}}
{{- end -}}
{{- end -}}

{{/* Removes the null defaults of the upstream chart from .map, in place. Helm
versions disagree on whether these survive the merge. Any other null stays. */}}
{{- define "tre.dropNullDefaults" -}}
{{- $map := .map -}}
{{- $paths := .paths -}}
{{- $prefix := .prefix -}}
{{- range $key := keys $map -}}
{{- $path := print $prefix $key -}}
{{- $value := index $map $key -}}
{{- if kindIs "map" $value -}}
{{- include "tre.dropNullDefaults" (dict "map" $value "paths" $paths "prefix" (print $path ".")) -}}
{{- else if and (kindIs "invalid" $value) (has $path $paths) -}}
{{- $_ := unset $map $key -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* The merged upstream values without the paths an operator may change. As
JSON, which sorts the keys and keeps the empty ones: an entry such as
hub.services.x: {} already creates a service. The parent chart writes into
"global", so tre.guards checks that map apart. */}}
{{- define "tre.upstreamDigest" -}}
{{- $jh := omit (deepCopy .Values.jupyterhub) "global" -}}
{{- $_ := set $jh "hub" (omit $jh.hub "resources" "nodeSelector") -}}
{{- $_ := set $jh.proxy "chp" (omit $jh.proxy.chp "resources" "nodeSelector") -}}
{{- $_ := set $jh "cull" (omit $jh.cull "timeout" "every" "maxAge") -}}
{{- $nulls := splitList "\n" (.Files.Get "files/upstream-null-defaults.txt") -}}
{{- include "tre.dropNullDefaults" (dict "map" $jh "paths" $nulls "prefix" "") -}}
{{- toJson $jh | sha256sum -}}
{{- end -}}

{{- define "tre.guards" -}}
{{- include "tre.sopsGuard" . -}}
{{- $v := .Values -}}
{{- $jh := $v.jupyterhub -}}
{{- if ne $v.cni "cilium" -}}
{{- fail (printf "charts/tre: cni must be cilium, because the network policies are CiliumNetworkPolicy objects (got %q)" $v.cni) -}}
{{- end -}}
{{- if ne .Release.Namespace "tre" -}}
{{- fail (printf "charts/tre: must be installed into the namespace tre (got %q)" .Release.Namespace) -}}
{{- end -}}
{{- range $key := list "domain" "existingHubHost" "email" "storageClassName" -}}
{{- if not (trim (get $v $key)) -}}
{{- fail (printf "charts/tre: %s must be set" $key) -}}
{{- end -}}
{{- end -}}
{{- range $key := list "domain" "existingHubHost" -}}
{{- if not (regexMatch "^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$" (get $v $key)) -}}
{{- fail (printf "charts/tre: %s must be a lower-case host name (got %q)" $key (get $v $key)) -}}
{{- end -}}
{{- end -}}
{{- if eq $v.domain $v.existingHubHost -}}
{{- fail (printf "charts/tre: domain must differ from the existing hub's host (both are %q)" $v.domain) -}}
{{- end -}}
{{- if not $v.allowedUsers -}}
{{- fail "charts/tre: allowedUsers must list at least one user" -}}
{{- end -}}
{{- range $user := $v.allowedUsers -}}
{{- if not (regexMatch "^[a-z0-9_][a-z0-9._@+-]{0,254}$" $user) -}}
{{- fail (printf "charts/tre: allowedUsers entry %q must be a user name in lower case, as the hub stores it, made of a-z 0-9 . _ @ + -" $user) -}}
{{- end -}}
{{- end -}}

{{- include "tre.requirePinned" (dict "name" "image" "image" $v.image) -}}
{{- include "tre.requirePinned" (dict "name" "postgres.image" "image" $v.postgres.image) -}}
{{- $digest := include "tre.upstreamDigest" . -}}
{{- if ne $digest "4f72f9ebb7bfaa829b58878f463b8c142c2cd1536b7eb1633b30f7c869cc8ad6" -}}
{{- fail (printf "charts/tre: a locked jupyterhub.* value was changed (digest %s). Only hub.resources, hub.nodeSelector, proxy.chp.resources, proxy.chp.nodeSelector, cull.timeout, cull.every and cull.maxAge may be set" $digest) -}}
{{- end -}}
{{- if or $v.global (ne (toJson $jh.global) "{\"safeToShowValues\":false}") -}}
{{- fail (printf "charts/tre: global.* and jupyterhub.global.* must not be set (keys: %s). safeToShowValues prints secrets, and the chart uses no other" (concat (keys (default dict $v.global)) (keys (default dict $jh.global)) | uniq | sortAlpha | join ", ")) -}}
{{- end -}}

{{- $timeout := int $jh.cull.timeout -}}
{{- $every := int $jh.cull.every -}}
{{- $maxAge := int $jh.cull.maxAge -}}
{{- if or (lt $maxAge 600) (gt $maxAge 86400) -}}
{{- fail "charts/tre: jupyterhub.cull.maxAge must be between 600 and 86400 seconds" -}}
{{- end -}}
{{- if or (lt $timeout 60) (gt $timeout $maxAge) -}}
{{- fail "charts/tre: jupyterhub.cull.timeout must be at least 60 seconds and at most jupyterhub.cull.maxAge" -}}
{{- end -}}
{{- if or (lt $every 30) (gt $every 600) -}}
{{- fail "charts/tre: jupyterhub.cull.every must be between 30 and 600 seconds" -}}
{{- end -}}

{{- range $owner, $resources := dict "session.gateway" $v.session.gateway.resources "session.desktop" $v.session.desktop.resources "postgres" $v.postgres.resources -}}
{{- range $part := list "requests" "limits" -}}
{{- $values := get $resources $part | default dict -}}
{{- range $resource, $value := $values -}}
{{- $unit := ternary "m?" "[MGT]i?" (eq $resource "cpu") -}}
{{- $text := toString $value -}}
{{- if and (not (kindIs "invalid" $value)) (not (and (regexMatch (printf "^[0-9]+([.][0-9]+)?(%s)$" $unit) $text) (regexMatch "[1-9]" $text))) -}}
{{- fail (printf "charts/tre: %s.resources.%s.%s must be a positive quantity such as 2, 500m or 4Gi (got %q)" $owner $part $resource $text) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if hasPrefix "session." $owner -}}
{{- range $resource := list "cpu" "memory" "ephemeral-storage" -}}
{{- if kindIs "invalid" (index ($resources.limits | default dict) $resource) -}}
{{- fail (printf "charts/tre: %s.resources.limits.%s must be set, so that one session cannot take a node" $owner $resource) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* temp_file_limit counts per server process. A process is a session's
connection, of which there are at most max_connections less the two reserved
kinds, or a parallel worker, at most max_worker_processes. The numbers are those
of files/postgres/postgresql.conf. */}}
{{- $database := $v.session.database -}}
{{- $connections := min (mul (len $v.allowedUsers) $database.connectionLimit) 92 -}}
{{- $temporary := mul (add $connections 8) (include "tre.mib" $database.tempFileLimit | int) -}}
{{- $data := include "tre.mib" $v.postgres.dataSize | int -}}
{{- if gt (mul 2 $temporary) $data -}}
{{- fail (printf "charts/tre: %d connections and 8 parallel workers with session.database.tempFileLimit=%s can write %d MiB of temporary files, more than half of postgres.dataSize (%d MiB). Raise postgres.dataSize or lower the limits" $connections $database.tempFileLimit $temporary $data) -}}
{{- end -}}
{{- if lt (include "tre.mib" $v.postgres.auditSize | int) 51200 -}}
{{- fail "charts/tre: postgres.auditSize must be at least 50Gi, so that the last 10% holds what is logged until the server has stopped" -}}
{{- end -}}

{{- range $key := list "authorizeUrl" "tokenUrl" "userdataUrl" -}}
{{- if not (regexMatch "^https?://([a-z0-9]([a-z0-9-]*[a-z0-9])?\\.)+[a-z][a-z0-9-]*(:[1-9][0-9]{0,4})?/[A-Za-z0-9._~!$&()*+,;=:@%/?-]*$" (get $v.identityProvider $key)) -}}
{{- fail (printf "charts/tre: identityProvider.%s must be a complete URL with a lower-case host name and a path (got %q)" $key (get $v.identityProvider $key)) -}}
{{- end -}}
{{- if gt (include "tre.endpoint" (get $v.identityProvider $key) | fromJson | dig "port" "" | int) 65535 -}}
{{- fail (printf "charts/tre: identityProvider.%s has a port above 65535" $key) -}}
{{- end -}}
{{- end -}}
{{/* The network policy sets the provider's namespace itself. */}}
{{- range $key := keys $v.identityProvider.podLabels -}}
{{- if regexMatch "^(k8s:|io[.]kubernetes[.]|io[.]cilium[.])" $key -}}
{{- fail (printf "charts/tre: identityProvider.podLabels must not have the key %q, which selects by namespace or another Cilium property" $key) -}}
{{- end -}}
{{- end -}}
{{- if not (hasPrefix "https://" $v.identityProvider.authorizeUrl) -}}
{{- fail "charts/tre: identityProvider.authorizeUrl must be an https:// URL" -}}
{{- end -}}
{{- range $key := list "tokenUrl" "userdataUrl" -}}
{{- $endpoint := include "tre.endpoint" (get $v.identityProvider $key) | fromJson -}}
{{- if hasSuffix ".svc" $endpoint.host -}}
{{- fail (printf "charts/tre: identityProvider.%s must name a cluster Service in full, as <service>.<namespace>.svc.cluster.local" $key) -}}
{{- end -}}
{{- if and (not $endpoint.namespace) (ne $endpoint.scheme "https") -}}
{{- fail (printf "charts/tre: identityProvider.%s must use https unless it names a cluster Service (got %q)" $key (get $v.identityProvider $key)) -}}
{{- end -}}
{{- end -}}
{{- if and $v.postgres.testFixture (ne $v.dataClassification "synthetic-and-open-only") -}}
{{- fail "charts/tre: postgres.testFixture requires dataClassification=synthetic-and-open-only" -}}
{{- end -}}

{{- if and $v.useExistingSecrets $v.secrets -}}
{{- fail "charts/tre: set EITHER useExistingSecrets=true OR SOPS-decrypted secrets.*, never both" -}}
{{- end -}}
{{- if not $v.useExistingSecrets -}}
{{- range $key := list "oauthClientId" "oauthClientSecret" "proxyAuthToken" "gateApiToken" "postgresSuperuserPassword" "postgresOwnerPassword" "postgresBrokerPassword" -}}
{{- if not (get $v.secrets $key) -}}
{{- fail (printf "charts/tre: secrets.%s is required (or set useExistingSecrets=true), see docs/tre-hub.md" $key) -}}
{{- end -}}
{{- end -}}
{{- if not (regexMatch "^[!-~]+$" $v.secrets.oauthClientId) -}}
{{- fail "charts/tre: secrets.oauthClientId must have no space or line break" -}}
{{- end -}}
{{- range $key, $value := omit $v.secrets "hubCookieSecret" "oauthClientId" -}}
{{- $length := ternary 16 32 (eq $key "oauthClientSecret") -}}
{{- if not (regexMatch (printf "^[!-~]{%d,}$" $length) (toString $value)) -}}
{{- fail (printf "charts/tre: secrets.%s must have at least %d characters and no space or line break (openssl rand -hex 32)" $key $length) -}}
{{- end -}}
{{- end -}}
{{- if not (regexMatch "^[0-9a-fA-F]{64}$" (default "" $v.secrets.hubCookieSecret)) -}}
{{- fail "charts/tre: secrets.hubCookieSecret is required and must be 64 hexadecimal characters (openssl rand -hex 32)" -}}
{{- end -}}
{{- end -}}
{{- end -}}
