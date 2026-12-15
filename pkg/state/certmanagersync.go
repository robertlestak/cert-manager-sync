package state

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	cmtypes "github.com/robertlestak/cert-manager-sync/internal/types"
	log "github.com/sirupsen/logrus"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	typedcorev1 "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/record"
	"k8s.io/client-go/util/homedir"
)

var (
	OperatorName  = "cert-manager-sync.lestak.sh"
	KubeClient    kubernetes.Interface
	EventRecorder record.EventRecorder
)

// kvPair represents a key-value pair.
type kvPair struct {
	Key   string
	Value any
}

// hashMapValues takes a map[string]any and returns a deterministic hash of its values.
func hashMapValues(m map[string]any) (string, error) {
	// Convert map to a slice of key-value pairs.
	var pairs []kvPair
	for k, v := range m {
		pairs = append(pairs, kvPair{Key: k, Value: v})
	}

	// Sort the slice by key.
	sort.Slice(pairs, func(i, j int) bool {
		return pairs[i].Key < pairs[j].Key
	})

	// Serialize the sorted key-value pairs.
	serialized, err := json.Marshal(pairs)
	if err != nil {
		return "", err // Handle serialization error.
	}

	// Hash the serialized string.
	hash := sha256.Sum256(serialized)

	// Return the hash as a hexadecimal string.
	return hex.EncodeToString(hash[:]), nil
}

func HashSecret(s *corev1.Secret) string {
	l := log.WithFields(log.Fields{
		"action": "hashSecret",
	})
	l.Debug("hashing secret")
	var secretHash string
	dataMap := make(map[string]any)
	jd, err := json.Marshal(s.Data)
	if err != nil {
		l.WithError(err).Errorf("json.Marshal error")
		return ""
	}
	if err := json.Unmarshal(jd, &dataMap); err != nil {
		l.WithError(err).Errorf("json.Unmarshal error")
		return ""
	}
	hashedData, err := hashMapValues(dataMap)
	if err != nil {
		l.WithError(err).Errorf("hashMapValues error")
		return ""
	}
	// do the same for operator annotations
	annotationsMap := make(map[string]any)
	for k, v := range s.Annotations {
		// we only care about annotations that start with the operator name
		// and we do not want to hash the hash annotation itself
		if strings.HasPrefix(k, OperatorName) && k != OperatorName+"/hash" {
			annotationsMap[k] = v
		}
		// remove operator-internal bookkeeping annotations from the hash so
		// that a failed sync/delete retry counter update does not look like a
		// material change and trigger a spurious re-sync.
		switch k {
		case OperatorName + "/failed-sync-attempts",
			OperatorName + "/next-retry",
			OperatorName + "/delete-attempts",
			OperatorName + "/next-delete":
			delete(annotationsMap, k)
		}
		// remove operator-managed write-back annotations (the remote resource id
		// the operator records after a successful sync, e.g. cloudflare-cert-id).
		// These are operator output, not user input. Hashing them lets an
		// external actor that rewrites or clears the annotation -- e.g. a GitOps
		// tool that owns the secret manifest and resets cert-id to "" -- look
		// like a material change, triggering an endless re-sync that mints a new
		// remote certificate each pass. See issue #51.
		if isManagedOutputAnnotation(k) {
			delete(annotationsMap, k)
		}
	}
	jd, err = json.Marshal(annotationsMap)
	if err != nil {
		l.WithError(err).Errorf("json.Marshal error")
		return ""
	}
	if err := json.Unmarshal(jd, &annotationsMap); err != nil {
		l.WithError(err).Errorf("json.Unmarshal error")
		return ""
	}
	hashedAnnotations, err := hashMapValues(annotationsMap)
	if err != nil {
		l.WithError(err).Errorf("hashMapValues error")
		return ""
	}
	// combine the two hashes
	secretHash = hashedData + hashedAnnotations
	// hash the combined hash
	hash := sha256.Sum256([]byte(secretHash))
	secretHash = hex.EncodeToString(hash[:])
	return secretHash
}

// isManagedOutputAnnotation reports whether k is an operator-managed write-back
// annotation of the form "<operator>/<store>-<key>" (optionally suffixed with a
// ".<index>" for multi-config secrets) where <store>/<key> is a known managed
// output key. These annotations are operator output and are excluded from the
// secret cache hash. See the comment in HashSecret and issue #51.
func isManagedOutputAnnotation(k string) bool {
	prefix := OperatorName + "/"
	if !strings.HasPrefix(k, prefix) {
		return false
	}
	rest := strings.TrimPrefix(k, prefix)
	// strip an optional ".<index>" suffix used to disambiguate multiple configs
	// for the same store (e.g. cloudflare-cert-id.0).
	if i := strings.LastIndex(rest, "."); i != -1 {
		if _, err := strconv.Atoi(rest[i+1:]); err == nil {
			rest = rest[:i]
		}
	}
	// the store name is the segment before the first '-'; the remainder is the
	// config key (which may itself contain '-', e.g. certificate-arn).
	dash := strings.Index(rest, "-")
	if dash == -1 {
		return false
	}
	return cmtypes.IsManagedOutputKey(rest[:dash], rest[dash+1:])
}

func cmsHash(s *corev1.Secret) string {
	l := log.WithFields(log.Fields{
		"action":    "cmsHash",
		"namespace": s.Namespace,
		"name":      s.Name,
	})
	l.Debug("cmsHash")
	var cmsHash string
	if s.Annotations[OperatorName+"/hash"] != "" {
		cmsHash = s.Annotations[OperatorName+"/hash"]
	}
	return cmsHash
}

func CacheChanged(s *corev1.Secret) bool {
	l := log.WithFields(
		log.Fields{
			"action":     "cacheChanged",
			"secretName": s.ObjectMeta.Name,
		},
	)
	l.Debug("checking cacheChanged")
	if os.Getenv("CACHE_DISABLE") == "true" {
		l.Debug("cache disabled")
		return true
	}
	secretHash := HashSecret(s)
	existingHash := cmsHash(s)
	l = l.WithFields(log.Fields{
		"secretHash":   secretHash,
		"existingHash": existingHash,
	})
	l.Debugf("secretHash=%s existingHash=%s", secretHash, existingHash)
	if secretHash != existingHash {
		l.Debugf("cache changed")
		return true
	}
	l.Debugf("cache not changed")
	return false
}

func CreateKubeClient() error {
	l := log.WithFields(
		log.Fields{
			"action": "createKubeClient",
		},
	)
	l.Debug("get createKubeClient")
	var kubeconfig string
	var err error
	if os.Getenv("KUBECONFIG") != "" {
		kubeconfig = os.Getenv("KUBECONFIG")
	} else if home := homedir.HomeDir(); home != "" {
		kubeconfig = filepath.Join(home, ".kube", "config")
	}
	var config *rest.Config
	// naïvely assume if no kubeconfig file that we are running in cluster
	if _, err := os.Stat(kubeconfig); os.IsNotExist(err) {
		config, err = rest.InClusterConfig()
		if err != nil {
			l.Debugf("res.InClusterConfig error=%v", err)
			return err
		}
	} else {
		config, err = clientcmd.BuildConfigFromFlags("", kubeconfig)
		if err != nil {
			l.Debugf("clientcmd.BuildConfigFromFlags error=%v", err)
			return err
		}
	}
	KubeClient, err = kubernetes.NewForConfig(config)
	if err != nil {
		l.Debugf("kubernetes.NewForConfig error=%v", err)
		return err
	}
	// Create broadcaster
	broadcaster := record.NewBroadcaster()
	broadcaster.StartRecordingToSink(&typedcorev1.EventSinkImpl{Interface: KubeClient.CoreV1().Events("")})

	// Create event recorder
	EventRecorder = broadcaster.NewRecorder(scheme.Scheme, corev1.EventSource{Component: OperatorName})
	return nil
}

func namespaceDisabled(n string) bool {
	// if DISABLED_NAMESPACES is set, don't watch those namespaces
	disabledNs := strings.Split(os.Getenv("DISABLED_NAMESPACES"), ",")
	for _, ns := range disabledNs {
		if ns == n {
			return true
		}
	}
	// if DISABLED_NAMESPACES is not set, watch all namespaces
	return false
}

func namespaceEnabled(n string) bool {
	// SECRETS_NAMESPACE is deprecated and has been replaced by ENABLED_NAMESPACES.
	// SECRETS_NAMESPACE will be removed in a future release
	// if a single SECRETS_NAMESPACE is set, only watch that namespace
	if os.Getenv("SECRETS_NAMESPACE") != "" && n != os.Getenv("SECRETS_NAMESPACE") {
		return false
	} else if os.Getenv("SECRETS_NAMESPACE") != "" && n == os.Getenv("SECRETS_NAMESPACE") {
		return true
	}
	// if ENABLED_NAMESPACES is set, only watch those namespaces
	if os.Getenv("ENABLED_NAMESPACES") != "" {
		enabledNs := strings.Split(os.Getenv("ENABLED_NAMESPACES"), ",")
		for _, ns := range enabledNs {
			if ns == n {
				return true
			}
		}
		// if ENABLED_NAMESPACES is set, but the namespace is not in the list, don't watch
		return false
	}
	// if ENABLED_NAMESPACES is not set, watch all namespaces
	return true
}

// NamespaceWatched reports whether secrets in namespace n are in the
// operator's scope, honouring DISABLED_NAMESPACES, ENABLED_NAMESPACES and the
// deprecated SECRETS_NAMESPACE.
func NamespaceWatched(n string) bool {
	return !namespaceDisabled(n) && namespaceEnabled(n)
}

func SecretWatched(s *corev1.Secret) bool {
	l := log.WithFields(
		log.Fields{
			"action":    "secretWatched",
			"secret":    s.ObjectMeta.Name,
			"namespace": s.ObjectMeta.Namespace,
		})
	l.Trace("checking if secret is watched")
	if s.Annotations[OperatorName+"/sync-enabled"] != "true" && s.Annotations[OperatorName+"/enabled"] != "true" {
		l.Trace("enabled not true")
		return false
	}
	if !NamespaceWatched(s.Namespace) {
		l.Debug("namespace not watched")
		return false
	}
	if len(s.Data["tls.crt"]) == 0 || len(s.Data["tls.key"]) == 0 {
		l.Debug("skipping secret without tls.crt or tls.key")
		return false
	}
	l.Debug("returning true")
	return true
}
