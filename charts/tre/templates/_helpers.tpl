{{- define "tre.labels" -}}
app.kubernetes.io/part-of: tre
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/* Scheme, host, port and, for a cluster Service, namespace of a URL, as JSON. */}}
{{- define "tre.endpoint" -}}
{{- $url := urlParse . -}}
{{- $parts := splitList ":" $url.host -}}
{{- $host := first $parts -}}
{{- $port := ternary "443" "80" (eq $url.scheme "https") -}}
{{- if gt (len $parts) 1 -}}{{- $port = last $parts -}}{{- end -}}
{{- $namespace := "" -}}
{{- if regexMatch "^[a-z0-9-]+\\.[a-z0-9-]+\\.svc\\.cluster\\.local$" $host -}}
{{- $namespace = index (splitList "." $host) 1 -}}
{{- end -}}
{{- dict "scheme" $url.scheme "host" $host "port" $port "namespace" $namespace | toJson -}}
{{- end -}}

{{/* Everything tre_hub.py reads that is not a secret. JSON leaves U+0085 as it is,
which would end a line of the ConfigMap. Known names only: the hub restarts
when this changes. */}}
{{- define "tre.hubConfig" -}}
{{- $v := .Values -}}
{{- $s := $v.session -}}
{{- dict
  "domain" $v.domain
  "allowedUsers" $v.allowedUsers
  "image" $v.image
  "storageClassName" $v.storageClassName
  "session" (dict
    "nodeSelector" $s.nodeSelector
    "workspaceSize" $s.workspaceSize
    "gateway" (pick $s.gateway "resources")
    "desktop" (pick $s.desktop "resources")
    "database" (pick $s.database "connectionLimit" "statementTimeout" "tempFileLimit"))
  "identityProvider" (pick $v.identityProvider "authorizeUrl" "tokenUrl" "userdataUrl" "usernameClaim" "scope" "loginService")
  "postgres" (dict "host" "tre-postgres.tre-data.svc.cluster.local" "port" 5432 "database" "tre")
  | toPrettyJson | replace "\u0085" "\\u0085" -}}
{{- end -}}

{{/* A size as a number of MiB. The schema allows Gi and Ti, and Postgres's MB
and GB, which are powers of two as well. */}}
{{- define "tre.mib" -}}
{{- $number := regexFind "^[0-9]+" . | int -}}
{{- $unit := regexFind "[A-Z]" . -}}
{{- mul $number (get (dict "M" 1 "G" 1024 "T" 1048576) $unit) -}}
{{- end -}}
