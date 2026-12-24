{{- define "platformRepo" -}}
{{- ((.Values.platform).repo) | default ((.Values.repo).url) -}}
{{- end -}}
{{- define "platformRev" -}}
{{- ((.Values.platform).revision) | default ((.Values.repo).branch) -}}
{{- end -}}
{{- define "configRepoUrl" -}}
{{- ((.Values.configRepo).url) | default ((.Values.repo).url) -}}
{{- end -}}
{{- define "configRepoRev" -}}
{{- ((.Values.configRepo).revision) | default "main" -}}
{{- end -}}
{{- define "clusterPath" -}}
{{- ((.Values.configRepo).clusterPath) | default "config" -}}
{{- end -}}
{{- define "appAutoSync" -}}
{{- $global := true -}}
{{- if hasKey .root.Values "autoSync" -}}
  {{- $global = .root.Values.autoSync -}}
{{- end -}}
{{- $overrides := default (dict) .root.Values.appAutoSync -}}
{{- if hasKey $overrides .name -}}
  {{- index $overrides .name -}}
{{- else -}}
  {{- $global -}}
{{- end -}}
{{- end -}}
{{- define "appProject" -}}
{{- $projects := default (dict) .root.Values.appProjects -}}
{{- if hasKey $projects .name -}}
  {{- index $projects .name -}}
{{- else if .defaultProject -}}
  {{- .defaultProject -}}
{{- else -}}
  default
{{- end -}}
{{- end -}}
{{- define "app" -}}
{{- $autoSync := true -}}
{{- if hasKey . "autoSync" -}}
  {{- $autoSync = .autoSync -}}
{{- end }}
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: {{ .name }}
  finalizers: [ resources-finalizer.argocd.argoproj.io ]
  {{- if .pruneProtection }}
  annotations:
    argocd.argoproj.io/sync-options: Prune=false
  {{- end }}
spec:
  project: {{ default "default" .project | quote }}
  destination:
    name: in-cluster
    namespace: {{ default .name .namespace }}
{{- if .extra }}
{{ .extra | indent 2 }}
{{- else }}
  source:
    path: charts/{{ .name }}
    repoURL: {{ .repo.url | quote }}
    targetRevision: {{ .repo.branch | quote }}
    {{- if .helm }}
    helm:
      {{ .helm | nindent 6 }}
    {{- end }}
{{- end }}
{{- if .ignoreDifferences }}
  ignoreDifferences:
{{ .ignoreDifferences | indent 2 }}
{{- end }}
  syncPolicy:
    {{- if $autoSync }}
    {{- $prune := true }}
    {{- if hasKey . "prune" }}{{- $prune = .prune }}{{- end }}
    automated:
      prune: {{ $prune }}
      selfHeal: true
    {{- end }}
    syncOptions:
    {{- /* Off where the chart itself has the Namespace, so that it has one owner. */}}
    {{- $createNamespace := ternary (list) (list "CreateNamespace") (default false .chartOwnsNamespace) }}
    {{- $syncOpts := concat $createNamespace (list "PruneLast" "ApplyOutOfSyncOnly" "ServerSideApply") -}}
    {{- range (default (list) .syncOpts | concat $syncOpts) }}{{ print "- " . "=true" | nindent 4 }}{{ end }}
{{- end }}
