{{- define "tre.labels" -}}
app.kubernetes.io/part-of: tre
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/* Any value on one line. JSON quotes every key and text, and mustToJson fails where
toYaml would write nothing. YAML would read U+0085 as a space. */}}
{{- define "tre.json" -}}
{{- mustToJson . | replace "\u0085" "\\u0085" -}}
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
  | mustToPrettyJson | replace "\u0085" "\\u0085" -}}
{{- end -}}

{{/* A size as a number of MiB. The schema allows Gi and Ti, and Postgres's MB
and GB, which are powers of two as well. */}}
{{- define "tre.mib" -}}
{{- $number := regexFind "^[0-9]+" . | int -}}
{{- $unit := regexFind "[A-Z]" . -}}
{{- mul $number (get (dict "M" 1 "G" 1024 "T" 1048576) $unit) -}}
{{- end -}}

{{/* A quantity of a run as a number: CPUs, or bytes. The guard has checked its form. */}}
{{- define "tre.quantity" -}}
{{- $unit := regexFind "[a-zA-Z]+$" . -}}
{{- mulf (trimSuffix $unit .) (get (dict "" 1 "m" 0.001 "M" 1e6 "G" 1e9 "T" 1e12 "Mi" 1048576 "Gi" 1073741824 "Ti" 1099511627776) $unit) -}}
{{- end -}}

{{/* An egress rule to the DNS server, for names of the cluster only. */}}
{{- define "tre.clusterDns" }}
- toEndpoints:
    - matchLabels:
        k8s:io.kubernetes.pod.namespace: kube-system
        k8s-app: kube-dns
  toPorts:
    - ports:
        - { port: "53", protocol: UDP }
        - { port: "53", protocol: TCP }
      rules:
        dns:
          # Any name in the cluster domain, at any depth (Cilium 1.19 or later),
          # so that a name with a search domain appended gets a proper answer.
          - matchPattern: "**.cluster.local"
{{- end -}}

{{/* A constant of docs/tre-airlock.md, for each pod of tre-airlock. */}}
{{- define "tre.airlockResources" -}}
{{- dict "requests" (dict "cpu" "100m" "memory" "256Mi") "limits" (dict "cpu" "1" "memory" "1Gi") | toJson -}}
{{- end -}}

{{/* The variables of a container of a run. The values of . are names of annotations: Kubernetes
replaces $(NAME) in a value that is written here, but not in one from fieldRef. */}}
{{- define "tre.runEnv" -}}
- { name: PGPORT, value: "5432" }
- { name: PGDATABASE, value: tre }
- { name: PGSSLMODE, value: require }
- { name: PGCHANNELBINDING, value: require }
{{- range $name, $annotation := set . "PGHOST" "database" }}
- name: {{ $name }}
  valueFrom:
    fieldRef:
      apiVersion: v1
      fieldPath: metadata.annotations['tre-airlock/{{ $annotation }}']
{{- end }}
- name: TRE_POD_UID
  valueFrom:
    fieldRef:
      apiVersion: v1
      fieldPath: metadata.uid
{{- end -}}
