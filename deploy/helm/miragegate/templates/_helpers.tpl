{{/*
MirageGate chart helpers.
*/}}

{{- define "miragegate.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "miragegate.fullname" -}}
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

{{- define "miragegate.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "miragegate.labels" -}}
helm.sh/chart: {{ include "miragegate.chart" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: miragegate
{{- with .Release.Name }}
app.kubernetes.io/instance: {{ . }}
{{- end }}
{{- end -}}

{{/* Component labels: include "miragegate.componentLabels" (dict "root" $ "component" "core") */}}
{{- define "miragegate.componentLabels" -}}
{{ include "miragegate.labels" .root }}
app.kubernetes.io/component: {{ .component }}
app.kubernetes.io/name: {{ include "miragegate.name" .root }}-{{ .component }}
{{- end -}}

{{- define "miragegate.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "miragegate.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/* Image tag: explicit value wins, else the chart appVersion. */}}
{{- define "miragegate.coreImage" -}}
{{- printf "%s:%s" .Values.core.image.repository (default .Chart.AppVersion .Values.core.image.tag) -}}
{{- end -}}

{{- define "miragegate.honeypotImage" -}}
{{- printf "%s:%s" .Values.honeypot.image.repository (default .Chart.AppVersion .Values.honeypot.image.tag) -}}
{{- end -}}

{{/* Shared canary token: user value or a per-release random fallback. */}}
{{- define "miragegate.canaryToken" -}}
{{- if .Values.secrets.canaryToken -}}
{{- .Values.secrets.canaryToken -}}
{{- else -}}
{{- randAlphaNum 32 -}}
{{- end -}}
{{- end -}}

{{/* Core service DNS name (honeypot callbacks + ForwardAuth upstreams). */}}
{{- define "miragegate.coreUrl" -}}
{{- printf "http://%s-core:%v" (include "miragegate.fullname" .) (.Values.core.port | int) -}}
{{- end -}}