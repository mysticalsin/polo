{{- define "polo-360.fullname" -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "polo-360.labels" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
polo.io/deployment-mode: {{ .Values.global.deploymentMode | quote }}
{{- end -}}

{{- define "polo-360.image" -}}
{{- if .registry -}}
{{- printf "%s%s" .registry .image -}}
{{- else -}}
{{- .image -}}
{{- end -}}
{{- end -}}
