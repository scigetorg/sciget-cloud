{{- define "tre.sopsGuard" -}}
{{- if .Values.sops -}}
{{- fail "SOPS-encrypted values file was not decrypted by helm-secrets before rendering charts/tre!" -}}
{{- end -}}
{{- end -}}

{{- define "tre.requirePinned" -}}
{{- if not (regexMatch "^[!-?A-~]+@sha256:[a-f0-9]{64}$" (toString .image)) -}}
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

{{/* The value at the dotted .path of .values, as JSON {"value": ...}. Null when it is missing. */}}
{{- define "tre.valueAt" -}}
{{- $value := .values -}}
{{- range $key := splitList "." .path -}}
{{- $value = index (ternary $value dict (kindIs "map" $value)) $key -}}
{{- end -}}
{{- dict "value" $value | toJson -}}
{{- end -}}

{{/* The name of a label or of a resource, as Kubernetes allows it. */}}
{{- define "tre.isName" -}}
{{- regexMatch "^([a-z0-9]([a-z0-9.-]*[a-z0-9])?/)?[A-Za-z0-9]([A-Za-z0-9._-]{0,61}[A-Za-z0-9])?$" . -}}
{{- end -}}

{{/* .value is a map, or missing. `default dict` would hide false, 0, "" and []. */}}
{{- define "tre.checkMap" -}}
{{- if not (has (kindOf .value) (list "map" "invalid")) -}}
{{- fail (printf "charts/tre: %s must be a map (got a %s)" .path (kindOf .value)) -}}
{{- end -}}
{{- end -}}

{{- define "tre.checkLabels" -}}
{{- $path := .path -}}
{{- include "tre.checkMap" (dict "path" $path "value" .labels) -}}
{{- range $key, $value := .labels -}}
{{- if not (and (kindIs "string" $value) (eq (include "tre.isName" $key) "true") (regexMatch "^([A-Za-z0-9]([A-Za-z0-9._-]{0,61}[A-Za-z0-9])?)?$" (toString $value))) -}}
{{- fail (printf "charts/tre: %s has an invalid label or value at %q" $path $key) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* What a parser or Helm treats as more than text. charts/apps refuses the same, but this
chart must hold alone. U+FFFD stands for a broken character, such as half of a
surrogate pair, and Helm rounds whole numbers from 2^53 up. */}}
{{- define "tre.checkText" -}}
{{- $path := trimPrefix "values." .path -}}
{{- $value := .value -}}
{{- if kindIs "map" $value -}}
{{- range $key, $item := $value -}}
{{- if eq $key "<<" -}}
{{- fail (printf "charts/tre: %s has the key <<, with which YAML merges maps" $path) -}}
{{- end -}}
{{- include "tre.checkText" (dict "path" (printf "a key of %s" $path) "value" $key) -}}
{{- include "tre.checkText" (dict "path" (printf "%s.%s" $path $key) "value" $item) -}}
{{- end -}}
{{- else if kindIs "slice" $value -}}
{{- range $item := $value -}}
{{- include "tre.checkText" (dict "path" $path "value" $item) -}}
{{- end -}}
{{- else if kindIs "string" $value -}}
{{- if regexMatch `[\x00-\x1f\x7f-\x9f\x{2028}\x{2029}\x{fdd0}-\x{fdef}\x{fffd}-\x{ffff}\x{1fffe}\x{1ffff}\x{2fffe}\x{2ffff}\x{3fffe}\x{3ffff}\x{4fffe}\x{4ffff}\x{5fffe}\x{5ffff}\x{6fffe}\x{6ffff}\x{7fffe}\x{7ffff}\x{8fffe}\x{8ffff}\x{9fffe}\x{9ffff}\x{afffe}\x{affff}\x{bfffe}\x{bffff}\x{cfffe}\x{cffff}\x{dfffe}\x{dffff}\x{efffe}\x{effff}\x{ffffe}\x{fffff}\x{10fffe}\x{10ffff}]` $value -}}
{{- fail (printf "charts/tre: %s has a line break, another control character or a code point that is no character" $path) -}}
{{- end -}}
{{- if contains "<no value>" $value -}}
{{- fail (printf "charts/tre: %s has the text <no value>, which Helm removes" $path) -}}
{{- end -}}
{{- /* A number of --set or of an Argo CD parameter is an int64. */ -}}
{{- else if has (kindOf $value) (list "float64" "int" "int64" "uint64") -}}
{{- if or (ge (float64 $value) 9007199254740992.0) (le (float64 $value) -9007199254740992.0) -}}
{{- fail (printf "charts/tre: %s is a number that Helm rounds. Write it in quotes" $path) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* The upstream chart writes jupyterhub.* with toYaml into its Secret, and the hub reads
that with another YAML parser, PyYAML. The two differ on what toYaml leaves without
quotes: a date that does not exist, a text such as 1.5e+999 or 0x10000000000000000, a
number such as 1e-09. */}}
{{- define "tre.checkUpstream" -}}
{{- $path := .path -}}
{{- $value := .value -}}
{{- if kindIs "map" $value -}}
{{- range $key, $item := $value -}}
{{- include "tre.checkUpstream" (dict "path" $path "value" $key) -}}
{{- include "tre.checkUpstream" (dict "path" (printf "%s.%s" $path $key) "value" $item) -}}
{{- end -}}
{{- else -}}
{{- $written := toYaml $value -}}
{{- $differs := regexMatch "^[0-9]+e" $written -}}
{{- if kindIs "string" $value -}}
{{- /* What PyYAML takes for a whole number, a number with a point, or a time. toYaml puts
quotes around a text that it would read as one of these itself, so this finds the rest. */ -}}
{{- $integer := "[-+]?(0b[01_]+|0[0-7_]+|0|[1-9][0-9_]*|0x[0-9a-fA-F_]+|[1-9][0-9_]*(:[0-5]?[0-9])+)" -}}
{{- $float := "[-+]?[0-9][0-9_]*[.][0-9_]*([eE][-+][0-9]+)?|[.][0-9][0-9_]*([eE][-+][0-9]+)?|[-+]?[0-9][0-9_]*(:[0-5]?[0-9])+[.][0-9_]*|[-+]?[.](inf|Inf|INF)|[.](nan|NaN|NAN)" -}}
{{- $time := "[0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}([Tt]|[ \\t]+)[0-9]{1,2}:[0-9]{2}:[0-9]{2}([.][0-9]*)?([ \\t]*(Z|[-+][0-9]{1,2}(:[0-9]{2})?))?" -}}
{{- $differs = and (eq $written $value) (regexMatch (printf "^(%s|%s|%s)$" $integer $float $time) $value) -}}
{{- end -}}
{{- if $differs -}}
{{- fail (printf "charts/tre: %s has %s, which the hub would read as another value. Write it in another way" $path $written) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "tre.guards" -}}
{{- include "tre.sopsGuard" . -}}
{{- $v := .Values -}}
{{- $jh := $v.jupyterhub -}}
{{- /* The names come first, because the check of the text says at which key it stopped. An entry may be a secret in the wrong
place, or a map with one as its key, so a message has only its number. */ -}}
{{- $people := dict "allowedUsers" $v.allowedUsers -}}
{{- if kindIs "map" $v.airlock -}}
{{- $_ := set $people "airlock.reviewers" (index $v.airlock "reviewers") -}}
{{- end -}}
{{- range $path, $users := $people -}}
{{- if not (has (kindOf $users) (list "slice" "invalid")) -}}
{{- fail (printf "charts/tre: %s must be set, as a slice" $path) -}}
{{- end -}}
{{- range $index, $user := $users -}}
{{- $entry := printf "%s entry %d" $path (add1 $index) -}}
{{- if or (not (kindIs "string" $user)) (not $user) -}}
{{- fail (printf "charts/tre: %s must be a name, a text that is not empty" $entry) -}}
{{- end -}}
{{- include "tre.checkText" (dict "path" $entry "value" $user) -}}
{{- if not (regexMatch "^[!-~]+$" $user) -}}
{{- fail (printf "charts/tre: %s must be a name of printable ASCII characters, without a space" $entry) -}}
{{- end -}}
{{- if has $user (slice $users 0 $index) -}}
{{- fail (printf "charts/tre: %s is there a second time" $entry) -}}
{{- end -}}
{{- if and (eq $path "allowedUsers") (not (regexMatch "^[a-z0-9_][a-z0-9._@+-]{0,254}$" $user)) -}}
{{- fail (printf "charts/tre: %s must be a user name in lower case, as the hub stores it, made of a-z 0-9 . _ @ + -" $entry) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{/* The digest below locks the rest of jupyterhub. */}}
{{- range $path, $value := dict "values" (omit $v "jupyterhub") "jupyterhub.cull" $jh.cull
  "jupyterhub.hub" (pick $jh.hub "resources" "nodeSelector") "jupyterhub.proxy.chp" (pick $jh.proxy.chp "resources" "nodeSelector") -}}
{{- include "tre.checkText" (dict "path" $path "value" $value) -}}
{{- end -}}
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

{{/* values.schema.json says the same, but Helm can be told to skip it. */}}
{{- range $path, $kind := dict
  "identityProvider.podLabels" "map" "identityProvider.scope" "slice" "ingress" "map" "tls" "map"
  "session.nodeSelector" "map" "session.gateway.resources" "map" "session.desktop.resources" "map"
  "session.database" "map" "postgres.resources" "map" "postgres.testFixture" "bool" "useExistingSecrets" "bool"
  "airlock" "map" "airlock.enabled" "bool" "airlock.drain" "bool" "airlock.domain" "string" "airlock.reviewers" "slice" "airlock.run.resources" "map" -}}
{{- if not (kindIs $kind (include "tre.valueAt" (dict "values" $v "path" $path) | fromJson).value) -}}
{{- fail (printf "charts/tre: %s must be set, as a %s" $path $kind) -}}
{{- end -}}
{{- end -}}
{{- $size := "^[1-9][0-9]*[MGT]i?$" -}}
{{- $large := "^[1-9][0-9]*(Gi|Ti)$" -}}
{{- /* Below 1 EiB. Kubernetes has 63 bits for the bytes, and the guard multiplies by four. */ -}}
{{- $bounded := "^([1-9][0-9]{0,8}Gi|[1-9][0-9]{0,5}Ti)$" -}}
{{- $label := "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$" -}}
{{- range $path, $pattern := dict
  "email" "^[!-~]+@[!-~]+$"
  "storageClassName" "^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$"
  "hubStorageSize" $size "session.workspaceSize" $size "postgres.dataSize" $large "postgres.tempSize" $large "postgres.auditSize" $large
  "airlock.dataSize" $bounded "airlock.backupSize" $bounded
  "dataClassification" "^[ -~]+$"
  "identityProvider.usernameClaim" "^[!-~]+$"
  "identityProvider.loginService" "^[^\\x00-\\x1f\\x7f-\\x9f\\x{2028}\\x{2029}]+$"
  "session.database.statementTimeout" "^[1-9][0-9]*(s|min|h)$"
  "session.database.tempFileLimit" "^[1-9][0-9]{0,6}(MB|GB)$"
  "ingress.className" $label "ingress.controllerNamespace" $label
  "tls.acmeServer" "^https://[!-~]+$" -}}
{{- $value := (include "tre.valueAt" (dict "values" $v "path" $path) | fromJson).value -}}
{{- if not (and (kindIs "string" $value) (regexMatch $pattern (toString $value))) -}}
{{- fail (printf "charts/tre: %s must be set, as a text that matches %s" $path $pattern) -}}
{{- end -}}
{{- end -}}
{{/* The hub calculates with these. The ranges of the culling times are below. */}}
{{- range $path, $pattern := dict
  "session.database.connectionLimit" "^[1-9][0-9]*$" "airlock.run.maxSeconds" "^[1-9][0-9]*$"
  "jupyterhub.cull.timeout" "^[0-9]+$" "jupyterhub.cull.every" "^[0-9]+$" "jupyterhub.cull.maxAge" "^[0-9]+$" -}}
{{- $value := (include "tre.valueAt" (dict "values" $v "path" $path) | fromJson).value -}}
{{- if not (and (kindIs "float64" $value) (regexMatch $pattern (toString $value))) -}}
{{- fail (printf "charts/tre: %s must be set, as a whole number without quotes, from 0 or 1 up" $path) -}}
{{- end -}}
{{- end -}}
{{- range $path, $value := dict "secrets" $v.secrets "global" $v.global -}}
{{- include "tre.checkMap" (dict "path" $path "value" $value) -}}
{{- end -}}
{{- range $scope := $v.identityProvider.scope -}}
{{- if not (and (kindIs "string" $scope) (regexMatch "^[!-~]+$" (toString $scope))) -}}
{{- fail "charts/tre: identityProvider.scope must be a list of names without a space or line break" -}}
{{- end -}}
{{- end -}}
{{- if not $v.identityProvider.podLabels -}}
{{- fail "charts/tre: identityProvider.podLabels must have a label, or the hub could reach every pod of that namespace" -}}
{{- end -}}
{{/* The network policy sets the provider's namespace itself. Cilium reads what
is before a colon as the source of a label, and "$" or "reserved." as the source
"reserved", with which a selector is no longer bound to this cluster. */}}
{{- range $key := keys $v.identityProvider.podLabels -}}
{{- if regexMatch "^[$]|:|^(reserved|io[.]kubernetes|io[.]cilium)[.]" $key -}}
{{- fail (printf "charts/tre: identityProvider.podLabels must not have the key %q, which selects by namespace or another Cilium property" $key) -}}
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

{{- range $path, $labels := dict "nodeSelector" $v.nodeSelector "session.nodeSelector" $v.session.nodeSelector "identityProvider.podLabels" $v.identityProvider.podLabels "jupyterhub.hub.nodeSelector" $jh.hub.nodeSelector "jupyterhub.proxy.chp.nodeSelector" $jh.proxy.chp.nodeSelector -}}
{{- include "tre.checkLabels" (dict "path" $path "labels" $labels) -}}
{{- end -}}

{{- range $owner, $resources := dict "session.gateway" $v.session.gateway.resources "session.desktop" $v.session.desktop.resources "postgres" $v.postgres.resources "airlock.run" $v.airlock.run.resources "jupyterhub.hub" $jh.hub.resources "jupyterhub.proxy.chp" $jh.proxy.chp.resources -}}
{{- include "tre.checkMap" (dict "path" (print $owner ".resources") "value" $resources) -}}
{{- if omit $resources "requests" "limits" -}}
{{- fail (printf "charts/tre: %s.resources may have requests and limits only" $owner) -}}
{{- end -}}
{{- range $part := list "requests" "limits" -}}
{{- $values := index $resources $part -}}
{{- include "tre.checkMap" (dict "path" (printf "%s.resources.%s" $owner $part) "value" $values) -}}
{{- range $resource, $value := $values -}}
{{/* The hub and the proxy take every quantity that Kubernetes knows. */}}
{{- $quantity := printf "^[0-9]+([.][0-9]+)?(%s)$" (ternary "m?" "[MGT]i?" (eq $resource "cpu")) -}}
{{- if hasPrefix "jupyterhub." $owner -}}
{{- $quantity = "^[+]?([0-9]+([.][0-9]*)?|[.][0-9]+)([KMGTPE]i|[numkMGTPE]|[eE][+-]?[0-9]+)?$" -}}
{{- end -}}
{{- $text := toString $value -}}
{{- if ne (include "tre.isName" $resource) "true" -}}
{{- fail (printf "charts/tre: %s.resources.%s has an invalid name %q" $owner $part $resource) -}}
{{- end -}}
{{- if eq $owner "airlock.run" -}}
{{- if not (or (kindIs "invalid" $value) (regexMatch (ternary "^[1-9][0-9]{0,5}m?$" "^[1-9][0-9]{0,5}[MG]i$" (eq $resource "cpu")) $text)) -}}
{{- fail (printf "charts/tre: airlock.run.resources.%s.%s must be %s, with at most 6 digits" $part $resource (ternary "whole cores or millicores, such as 2 or 500m" "a whole number of Mi or Gi, such as 512Mi or 4Gi" (eq $resource "cpu"))) -}}
{{- end -}}
{{- else if and (not (kindIs "invalid" $value)) (not (and (regexMatch $quantity $text) (regexMatch "^[+]?[0-9.]*[1-9]" $text))) -}}
{{- fail (printf "charts/tre: %s.resources.%s.%s must be a positive quantity such as 2, 500m or 4Gi (got %q)" $owner $part $resource $text) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if or (hasPrefix "session." $owner) (eq $owner "airlock.run") -}}
{{- range $resource := list "cpu" "memory" "ephemeral-storage" -}}
{{- if kindIs "invalid" (index (default dict $resources.limits) $resource) -}}
{{- fail (printf "charts/tre: %s.resources.limits.%s must be set, so that one session or run cannot take a node" $owner $resource) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- range $path, $pod := dict "jupyterhub.hub" $jh.hub "jupyterhub.proxy.chp" $jh.proxy.chp -}}
{{- include "tre.checkUpstream" (dict "path" $path "value" (pick $pod "nodeSelector" "resources")) -}}
{{- end -}}

{{/* The volume bounds the temporary files of all sessions together. This keeps
half of it for the others while one session stays within temp_file_limit, which
counts per server process: a connection of the session, of which the server takes
92 at most, or a parallel worker. The numbers are those of
files/postgres/postgresql.conf. */}}
{{- $database := $v.session.database -}}
{{- $processes := add (min 92 (int64 $database.connectionLimit)) 8 -}}
{{/* PostgreSQL keeps temp_file_limit as a 32-bit count of kB. */}}
{{- if gt (include "tre.mib" $database.tempFileLimit | int) 2097151 -}}
{{- fail (printf "charts/tre: session.database.tempFileLimit=%s is more than PostgreSQL takes, which is 2097151MB or 2047GB" $database.tempFileLimit) -}}
{{- end -}}
{{- $temporary := mul $processes (include "tre.mib" $database.tempFileLimit | int) -}}
{{- $volume := include "tre.mib" $v.postgres.tempSize | int -}}
{{- if gt (mul 2 $temporary) $volume -}}
{{- fail (printf "charts/tre: the %d processes of one session with session.database.tempFileLimit=%s can write %d MiB of temporary files, more than half of postgres.tempSize (%d MiB). Raise postgres.tempSize or lower the limits" $processes $database.tempFileLimit $temporary $volume) -}}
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

{{/* docs/tre-airlock.md, "Guards". Its other values come with the unit that uses them. */}}
{{- with omit $v.airlock "enabled" "drain" "domain" "reviewers" "dataSize" "backupSize" "run" -}}
{{- fail (printf "charts/tre: airlock has keys that this version of the chart does not know: %s" (keys . | sortAlpha | join ", ")) -}}
{{- end -}}
{{- with omit $v.airlock.run "maxSeconds" "resources" -}}
{{- fail (printf "charts/tre: airlock.run has keys that this version of the chart does not know: %s" (keys . | sortAlpha | join ", ")) -}}
{{- end -}}
{{- range $part, $values := $v.airlock.run.resources -}}
{{- with omit (default dict $values) "cpu" "memory" "ephemeral-storage" -}}
{{- fail (printf "charts/tre: airlock.run.resources.%s may have cpu, memory and ephemeral-storage only" $part) -}}
{{- end -}}
{{- end -}}
{{- /* As the pod gets them, so also the request of values.yaml beside a lower limit. */ -}}
{{- $resources := $v.airlock.run.resources -}}
{{- range $name := list "cpu" "memory" "ephemeral-storage" -}}
{{- $limit := index $resources.limits $name | toString -}}
{{- $request := index (default dict $resources.requests) $name -}}
{{- if and (not (kindIs "invalid" $request)) (gt (include "tre.quantity" (toString $request) | int64) (include "tre.quantity" $limit | int64)) -}}
{{- fail (printf "charts/tre: airlock.run.resources.requests.%s (%s) is above airlock.run.resources.limits.%s (%s). Set both" $name (toString $request) $name $limit) -}}
{{- end -}}
{{- end -}}
{{- $seconds := int $v.airlock.run.maxSeconds -}}
{{- if or (lt $seconds 60) (gt $seconds 14400) -}}
{{- fail "charts/tre: airlock.run.maxSeconds must be between 60 and 14400" -}}
{{- end -}}
{{- /* Also with the airlock off, and without the value, as for allowedUsers. */ -}}
{{- range $user := $v.airlock.reviewers -}}
{{- if or (not (kindIs "string" $user)) (not $user) -}}
{{- fail "charts/tre: airlock.reviewers must list names, each of them a text that is not empty" -}}
{{- end -}}
{{- end -}}
{{- if $v.airlock.enabled -}}
{{- if ne $v.dataClassification "synthetic-and-open-only" -}}
{{- fail "charts/tre: airlock.enabled requires dataClassification=synthetic-and-open-only" -}}
{{- end -}}
{{- if not (semverCompare ">=1.30-0" .Capabilities.KubeVersion.Version) -}}
{{- fail (printf "charts/tre: airlock.enabled requires Kubernetes 1.30 or later (got %s)" .Capabilities.KubeVersion.Version) -}}
{{- end -}}
{{- $domain := $v.airlock.domain -}}
{{- range $part := splitList "." $domain -}}
{{- if or (not (regexMatch $label $part)) (gt (len $domain) 253) -}}
{{- fail (printf "charts/tre: airlock.domain must be set, as a lower-case host name (got %q)" $domain) -}}
{{- end -}}
{{- end -}}
{{- if eq $domain $v.existingHubHost -}}
{{- fail (printf "charts/tre: airlock.domain must differ from the existing hub's host (both are %q)" $domain) -}}
{{- end -}}
{{- /* Browsers count both as one site, and the first label tells them apart. */ -}}
{{- $first := splitList "." $domain | first -}}
{{- $rest := trimPrefix $first $domain -}}
{{- $hubLabel := splitList "." $v.domain | first -}}
{{- if or (eq $first $hubLabel) (ne $rest (trimPrefix $hubLabel $v.domain)) (not (hasPrefix "." $rest)) -}}
{{- fail (printf "charts/tre: airlock.domain must be a sibling of domain: the same but for the first label, which must be another one (got %q beside %q)" $domain $v.domain) -}}
{{- end -}}
{{- if not $v.airlock.reviewers -}}
{{- fail "charts/tre: airlock.reviewers must list at least one user" -}}
{{- end -}}
{{- range $index, $user := $v.airlock.reviewers -}}
{{- if not (has $user $v.allowedUsers) -}}
{{- fail (printf "charts/tre: airlock.reviewers entry %d is not in allowedUsers" (add1 $index)) -}}
{{- end -}}
{{- end -}}
{{- $records := include "tre.mib" $v.airlock.dataSize | int -}}
{{- if lt $records 20480 -}}
{{- fail "charts/tre: airlock.dataSize must be at least 20Gi" -}}
{{- end -}}
{{- if lt (include "tre.mib" $v.airlock.backupSize | int) (mul 4 $records | int) -}}
{{- fail (printf "charts/tre: airlock.backupSize (%s) must be at least four times airlock.dataSize (%s), for two dumps and room for the next one" $v.airlock.backupSize $v.airlock.dataSize) -}}
{{- end -}}
{{- end -}}

{{- if and $v.useExistingSecrets $v.secrets -}}
{{- fail "charts/tre: set EITHER useExistingSecrets=true OR SOPS-decrypted secrets.*, never both" -}}
{{- end -}}
{{- if not $v.useExistingSecrets -}}
{{- $required := list "oauthClientId" "oauthClientSecret" "proxyAuthToken" "gateApiToken" "postgresSuperuserPassword" "postgresOwnerPassword" "postgresBrokerPassword" -}}
{{- if $v.airlock.enabled -}}
{{- $required = concat $required (list "airlockControllerPassword" "airlockWebPassword" "airlockBackupPassword" "postgresAirlockPassword" "airlockApiToken") -}}
{{- end -}}
{{- range $key := $required -}}
{{- if not (get $v.secrets $key) -}}
{{- fail (printf "charts/tre: secrets.%s is required (or set useExistingSecrets=true), see docs/tre-hub.md" $key) -}}
{{- end -}}
{{- end -}}
{{- range $key, $value := $v.secrets -}}
{{- if not (kindIs "string" $value) -}}
{{- fail (printf "charts/tre: secrets.%s must be a text (got a %s)" $key (kindOf $value)) -}}
{{- end -}}
{{- end -}}
{{- if not (regexMatch "^[!-~]+$" $v.secrets.oauthClientId) -}}
{{- fail "charts/tre: secrets.oauthClientId must have no space or line break" -}}
{{- end -}}
{{- range $key, $value := omit $v.secrets "hubCookieSecret" "oauthClientId" -}}
{{- $length := ternary 16 32 (eq $key "oauthClientSecret") -}}
{{- if not (regexMatch (printf "^[!-~]{%d,}$" $length) $value) -}}
{{- fail (printf "charts/tre: secrets.%s must have at least %d characters and no space or line break (openssl rand -hex 32)" $key $length) -}}
{{- end -}}
{{- end -}}
{{- if not (regexMatch "^[0-9a-fA-F]{64}$" (default "" $v.secrets.hubCookieSecret)) -}}
{{- fail "charts/tre: secrets.hubCookieSecret is required and must be 64 hexadecimal characters (openssl rand -hex 32)" -}}
{{- end -}}
{{- end -}}
{{- end -}}
