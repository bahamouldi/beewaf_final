import jenkins.model.*
import com.cloudbees.plugins.credentials.*
import com.cloudbees.plugins.credentials.domains.*
import com.cloudbees.jenkins.plugins.sshcredentials.impl.*

def domain = Domain.global()
def store = Jenkins.instance.getExtensionList("com.cloudbees.plugins.credentials.SystemCredentialsProvider")[0].getStore()

// Read the actual SSH key from file (copied to Jenkins container)
def privateKeyContent = new File("/tmp/id_ed25519").text

def privateKey = new BasicSSHUserPrivateKey(
    CredentialsScope.GLOBAL,
    "ssh-dpc-credentials",
    "baha",
    new BasicSSHUserPrivateKey.DirectEntryPrivateKeySource(privateKeyContent),
    "",
    "DPC SSH Key for BeeWAF Pipeline"
)

store.addCredentials(domain, privateKey)
println "SSH credential ssh-dpc-credentials created successfully!"
