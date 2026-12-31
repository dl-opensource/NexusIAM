{{/*
Naming and labelling helpers.

Object names follow "<fullname>-<component>", which reproduces deploy/k8s exactly for
a release named "nexusiam" (fullname collapses to the chart name in that case).
*/}}

{{- define "nexusiam.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "nexusiam.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "nexusiam.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "nexusiam.namespace" -}}
{{- .Values.namespace.name | default .Release.Namespace -}}
{{- end -}}

{{/* Application version used for the version label and default image tags. */}}
{{- define "nexusiam.appVersion" -}}
{{- .Values.image.tag | default .Chart.AppVersion | printf "%v" -}}
{{- end -}}

{{- define "nexusiam.serverName" -}}{{ printf "%s-server" (include "nexusiam.fullname" .) }}{{- end -}}
{{- define "nexusiam.consoleName" -}}{{ printf "%s-console" (include "nexusiam.fullname" .) }}{{- end -}}
{{- define "nexusiam.gatewayName" -}}{{ printf "%s-gateway" (include "nexusiam.fullname" .) }}{{- end -}}
{{- define "nexusiam.docsName" -}}{{ printf "%s-docs" (include "nexusiam.fullname" .) }}{{- end -}}
{{- define "nexusiam.mysqlName" -}}{{ printf "%s-mysql" (include "nexusiam.fullname" .) }}{{- end -}}
{{- define "nexusiam.redisName" -}}{{ printf "%s-redis" (include "nexusiam.fullname" .) }}{{- end -}}
{{- define "nexusiam.configName" -}}{{ printf "%s-config" (include "nexusiam.fullname" .) }}{{- end -}}
{{- define "nexusiam.secretRefName" -}}
{{- .Values.secrets.existingSecret | default (printf "%s-secret" (include "nexusiam.fullname" .)) -}}
{{- end -}}
{{- define "nexusiam.gatewayConfigName" -}}{{ printf "%s-gateway-config" (include "nexusiam.fullname" .) }}{{- end -}}
{{- define "nexusiam.pvcName" -}}
{{- .Values.server.persistence.claimName | default (printf "%s-data" (include "nexusiam.serverName" .)) -}}
{{- end -}}

{{/*
Image reference.
Usage: include "nexusiam.image" (dict "root" $ "image" .Values.image.server "defaultTag" "")
Priority: per-image tag > chart constant > image.tag > appVersion.
*/}}
{{- define "nexusiam.image" -}}
{{- $root := .root -}}
{{- $repository := required "image repository is required" .image.repository -}}
{{- $tag := .image.tag | default .defaultTag | default $root.Values.image.tag | default $root.Chart.AppVersion | printf "%v" -}}
{{- $registry := $root.Values.image.registry | trimSuffix "/" -}}
{{- if $registry -}}
{{- printf "%s/%s:%s" $registry $repository $tag -}}
{{- else -}}
{{- printf "%s:%s" $repository $tag -}}
{{- end -}}
{{- end -}}

{{- define "nexusiam.serverImage" -}}
{{- include "nexusiam.image" (dict "root" . "image" .Values.image.server) -}}
{{- end -}}
{{- define "nexusiam.consoleImage" -}}
{{- include "nexusiam.image" (dict "root" . "image" .Values.image.console) -}}
{{- end -}}
{{- define "nexusiam.docsImage" -}}
{{- include "nexusiam.image" (dict "root" . "image" .Values.image.docs) -}}
{{- end -}}
{{- define "nexusiam.gatewayImage" -}}
{{- include "nexusiam.image" (dict "root" . "image" .Values.image.gateway "defaultTag" "1.27-alpine") -}}
{{- end -}}
{{- define "nexusiam.mysqlImage" -}}
{{- include "nexusiam.image" (dict "root" . "image" .Values.image.mysql "defaultTag" "8.4") -}}
{{- end -}}
{{- define "nexusiam.redisImage" -}}
{{- include "nexusiam.image" (dict "root" . "image" .Values.image.redis "defaultTag" "7.4") -}}
{{- end -}}

{{/* Selector labels: immutable, so they must never carry the version. */}}
{{- define "nexusiam.selectorLabels" -}}
app.kubernetes.io/name: {{ include "nexusiam.name" .root }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- if .tier }}
tier: {{ .tier }}
{{- end }}
{{- end -}}

{{/*
Full label set for metadata blocks.
Usage: include "nexusiam.componentLabels" (dict "root" $ "component" "server" "tier" "datastore" "version" (include "nexusiam.appVersion" .))
`version` is optional: deploy/k8s labels only the NexusIAM workloads with it, the
nginx gateway and the bundled datastores carry their own image tags instead.
*/}}
{{- define "nexusiam.componentLabels" -}}
helm.sh/chart: {{ include "nexusiam.chart" .root }}
{{ include "nexusiam.selectorLabels" . }}
app.kubernetes.io/part-of: {{ include "nexusiam.name" .root }}
app.kubernetes.io/managed-by: {{ .root.Release.Service }}
{{- with .version }}
app.kubernetes.io/version: {{ . | quote }}
{{- end }}
{{- end -}}

{{/* Chart-wide labels for objects that are not tied to one component. */}}
{{- define "nexusiam.labels" -}}
helm.sh/chart: {{ include "nexusiam.chart" . }}
app.kubernetes.io/name: {{ include "nexusiam.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/part-of: {{ include "nexusiam.name" . }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/version: {{ include "nexusiam.appVersion" . | quote }}
{{- end -}}

{{/* imagePullSecrets block, shared by every pod spec. Call with nindent at the pod level. */}}
{{- define "nexusiam.imagePullSecrets" -}}
{{- with .Values.imagePullSecrets -}}
imagePullSecrets:
{{ toYaml . | indent 2 }}
{{- end -}}
{{- end -}}

{{/*
Host and origin derived from config.baseUrl.
The origin drops any path so that CORS and the console links point at the scheme and
host only.
*/}}
{{- define "nexusiam.baseHost" -}}
{{- $u := urlParse (.Values.config.baseUrl | default "") -}}
{{- regexReplaceAll ":[0-9]+$" ($u.host | default "") "" -}}
{{- end -}}

{{- define "nexusiam.origin" -}}
{{- $u := urlParse (.Values.config.baseUrl | default "") -}}
{{- $host := $u.host | default "" -}}
{{- if $host -}}
{{- printf "%s://%s" ($u.scheme | default "https") $host -}}
{{- end -}}
{{- end -}}

{{/* JDBC URL: explicit value > external > bundled service. */}}
{{- define "nexusiam.datasourceUrl" -}}
{{- if .Values.config.datasourceUrl -}}
{{- .Values.config.datasourceUrl -}}
{{- else -}}
{{- $ext := .Values.external.database -}}
{{- if $ext.url -}}
{{- $ext.url -}}
{{- else -}}
{{- $host := $ext.host | default (include "nexusiam.mysqlName" .) -}}
{{- $port := $ext.port | default "3306" -}}
{{- printf "jdbc:mysql://%s:%v/%v?%v" $host $port .Values.mysql.auth.database $ext.params -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "nexusiam.redisHost" -}}
{{- .Values.config.redisHost | default .Values.external.redis.host | default (include "nexusiam.redisName" .) -}}
{{- end -}}

{{- define "nexusiam.redisPort" -}}
{{- .Values.config.redisPort | default .Values.external.redis.port | default "6379" | printf "%v" -}}
{{- end -}}

{{- define "nexusiam.redisDatabase" -}}
{{- .Values.config.redisDatabase | default .Values.external.redis.database | default "0" | printf "%v" -}}
{{- end -}}

{{/* Host used by the nginx issuer map. */}}
{{- define "nexusiam.issuerRedirectHosts" -}}
{{- $hosts := list -}}
{{- if .Values.ingress.enabled -}}
{{- $hosts = append $hosts .Values.ingress.host -}}
{{- else -}}
{{- $hosts = append $hosts (include "nexusiam.baseHost" .) -}}
{{- end -}}
{{- range $extra := .Values.gateway.config.issuerRedirectHosts -}}
{{- $hosts = append $hosts $extra -}}
{{- end -}}
{{- $hosts | uniq -}}
{{- end -}}
