package spiralcraft.acmessl;

import org.shredzone.acme4j.util.KeyPairUtils;
import org.shredzone.acme4j.Account;
import org.shredzone.acme4j.AccountBuilder;
import org.shredzone.acme4j.Authorization;
import org.shredzone.acme4j.Identifier;
import org.shredzone.acme4j.Login;
import org.shredzone.acme4j.Order;
import org.shredzone.acme4j.Session;
import org.shredzone.acme4j.Status;
import org.shredzone.acme4j.Certificate;
import org.shredzone.acme4j.challenge.TlsAlpn01Challenge;
import org.shredzone.acme4j.exception.AcmeException;
import org.shredzone.acme4j.util.CSRBuilder;
import org.shredzone.acme4j.util.CertificateUtils;

import spiralcraft.common.LifecycleException;
import spiralcraft.log.ClassLog;
import spiralcraft.log.Level;
import spiralcraft.vfs.Resource;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.StringWriter;
import java.net.URI;
import java.net.URL;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.UnrecoverableKeyException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;

import javax.net.ssl.KeyManager;
import javax.net.ssl.X509ExtendedKeyManager;

import spiralcraft.pioneer.net.CertManager;
import spiralcraft.util.Path;
import spiralcraft.util.string.DateToString;

public class AcmeCertManager
  implements CertManager
{
  private final ClassLog log=ClassLog.getInstance(getClass());
  
  private Resource accountKeystoreResource;
  private String accountKeystorePassphrase;
  private String accountContactURI="mailto:acme@example.com";
  
  private Resource certKeystoreResource;
  private Resource csrResource;
  private Resource certChainResource;
  private String certKeystorePassphrase;
  private String certAlias;
  private String subjectName="test.example.com";
  private int accountValidity=365;
  private String accountKeyAlias="account";
  private URI providerURI=URI.create("acme://letsencrypt.org/staging");

  private String domain;
  private String organization;
  
  private TlsAlpn01Challenge pendingAlpn01Challenge;
  private Identifier alpn01Identifier;
  private KeyPair alpn01KeyPair;
  private X509Certificate alpn01Cert;
  
  private Resource processStateResource;
  private AcmeProcessState processState;

  
  public void setAccountKeystoreResource(Resource accountKeystoreResource)
  { this.accountKeystoreResource=accountKeystoreResource;
  }
  
  public void setAccountKeystorePassphrase(String accountKeystorePassphrase)
  { this.accountKeystorePassphrase=accountKeystorePassphrase;
  }
  
  public void setAccountContactURI(String accountContactURI)
  { this.accountContactURI=accountContactURI;
  }
  
  public void setProviderURI(URI providerURI)
  { this.providerURI=providerURI;
  }
  
  /**
   * The domain of the certificate is being managed
   * 
   * @param domain
   */
  public void setDomain(String domain)
  { this.domain=domain;
  }
  
  public void setOrganization(String organization)
  { this.organization=organization;
  }
  

  private Resource resolveResource(String localName)
    throws IOException
  { return certKeystoreResource.getParent().resolve(Path.create(localName));
  }
  
  @Override
  public void start()
    throws LifecycleException
  { 
    try
    {
      if (processStateResource==null)
      { processStateResource=resolveResource("acmeProcessState.json");
      }
      processState=AcmeProcessState.resolve(processStateResource);
    }
    catch (IOException x)
    { throw new LifecycleException("Error starting AcmeCertManager",x);
    }
  }
  
  @Override
  public void stop()
  {
  }  

  public KeyPair generateAccountKeyPair()
    throws IOException
  {
    KeyPair accountKeyPair = KeyPairUtils.createKeyPair(2048);
    return accountKeyPair;
  }
  
  private void logKeyPair(KeyPair kp)
  {
    try
    {
      StringWriter writer=new StringWriter();
      try (writer) { KeyPairUtils.writeKeyPair(kp, writer);}
      log.fine("Key Pair: "+writer.toString());
    }
    catch (IOException x)
    { log.fine("IOException writing keypair "+kp,x);
    }

  }

  @Override
  public void refreshKeystore()
    throws IOException
          ,KeyStoreException
          ,CertificateException
          ,NoSuchAlgorithmException
          ,UnrecoverableKeyException
  { 
    KeyPair accountKeyPair=ensureAccountKeyPair();
    try
    {
      Session session=establishSession();
      Account account=ensureAccount(session,accountKeyPair);
      Order order = account.newOrder()
          .domains(domain)
          .create();    
      log.fine(order.getJSON().toString());
      for (Authorization auth : order.getAuthorizations()) 
      {
        log.fine(auth.getJSON().toString());
        if (auth.getStatus() != Status.VALID) 
        {
          TlsAlpn01Challenge challenge = auth.findChallenge(TlsAlpn01Challenge.class);
          alpn01Identifier = auth.getIdentifier();
          byte[] acmeValidation = challenge.getAcmeValidation();
          alpn01KeyPair = KeyPairUtils.createKeyPair(2048);
          alpn01Cert = CertificateUtils
            .createTlsAlpn01Certificate(alpn01KeyPair,alpn01Identifier,acmeValidation);
          pendingAlpn01Challenge=challenge;
        }
        else
        { 
          byte[] csr=prepareDomainCSR(domain);
          log.fine("Sending CSR");
          order.execute(csr);
        }
      }
      
      if (order.getStatus()==Status.VALID)
      { 
        Certificate cert=order.getCertificate();
        log.fine("Got cert "+cert);
        List<X509Certificate> chain = cert.getCertificateChain();
        if (certChainResource==null)
        { certChainResource
           =resolveResource(domain+".chain.crt");
        }
        try (OutputStreamWriter out 
              = new OutputStreamWriter(certChainResource.getOutputStream())
            )
        { 
          cert.writeCertificate(out);
          out.flush();
        }
        importDomainCertChain(chain);
      }
    }
    catch (AcmeException x)
    { throw new IOException("Error accessing account",x);
    }

  }
  
  private void importDomainCertChain(List<X509Certificate> chain) 
    throws KeyStoreException
          , IOException
          , NoSuchAlgorithmException
          , CertificateException, UnrecoverableKeyException
  {
    KeyStore ks = KeyStore.getInstance("pkcs12");
    try (InputStream in=certKeystoreResource.getInputStream())
    { ks.load(in,this.certKeystorePassphrase.toCharArray());
    }
    Key key=ks.getKey(certAlias,certKeystorePassphrase.toCharArray());
    X509Certificate[] certArray=new X509Certificate[chain.size()];
    chain.toArray(certArray);
    ks.setKeyEntry
      (certAlias, key, certKeystorePassphrase.toCharArray(), certArray);
    try (OutputStream out=certKeystoreResource.getOutputStream())
    { ks.store(out,certKeystorePassphrase.toCharArray());
    }
    log.fine("Imported cert chain into keystore");      
  }
  
  private byte[] prepareDomainCSR(String domain)
    throws IOException
           , KeyStoreException
           , NoSuchAlgorithmException
           , CertificateException
  {
    KeyPair domainKeyPair=KeyPairUtils.createKeyPair(2048);
    storeDomainKeyPair(domainKeyPair);
    CSRBuilder csrb = new CSRBuilder();
    csrb.addDomain(domain);
    csrb.setOrganization(organization);
    csrb.sign(domainKeyPair);
    byte[] csr = csrb.getEncoded();
    
    if (csrResource==null)
    { csrResource=resolveResource(domain+".csr");
    }
    
    
    try (OutputStreamWriter out
          =new OutputStreamWriter(csrResource.getOutputStream())
        )
    { csrb.write(out);
    }
    return csr;
    
  }
  
  private void storeDomainKeyPair(KeyPair domainKeyPair) 
    throws KeyStoreException
         , NoSuchAlgorithmException
         , CertificateException
         , IOException
  {
    KeyStore ks = KeyStore.getInstance("pkcs12");
    ks.load(null,certKeystorePassphrase.toCharArray());
    X509Certificate pkcert
      =CertificateUtils.createTestRootCertificate
        ("CN="+domain+", O=\""+organization+"\""
        ,Instant.now()
        ,Instant.now().plusSeconds(accountValidity * 86400)
        ,domainKeyPair
        );
    ks.setKeyEntry
      (certAlias
      ,domainKeyPair.getPrivate()
      ,certKeystorePassphrase.toCharArray()
      ,new X509Certificate[] { pkcert }
      );
    try (OutputStream out=certKeystoreResource.getOutputStream())
    { ks.store(out,certKeystorePassphrase.toCharArray());
    }
    log.fine("Generated new account key");
  }
  
  @Override
  public KeyManager decorateKeyManager(KeyManager keyManager)
  {
    if (keyManager instanceof X509ExtendedKeyManager)
    { 
      AcmeKeyManagerWrapper kmw 
        =new AcmeKeyManagerWrapper((X509ExtendedKeyManager) keyManager,this);
      kmw.addAlpn01Entry(domain,alpn01Identifier,alpn01KeyPair,alpn01Cert);
      return kmw;
    }
    else
    { return keyManager;
    }
  }
  
  private Account ensureAccount(Session session,KeyPair accountKeyPair)
    throws AcmeException,IOException
  {
    Account account;
    if (processState.getStatus().compareTo(AcmeProcessStatus.AccountValid)<0)
    {
      account=new AccountBuilder()
          .addContact(accountContactURI)
          .agreeToTermsOfService()
          .useKeyPair(accountKeyPair)
          .create(session);
      URL accountLocationUrl = account.getLocation();
      processState.setAccountLocation(accountLocationUrl);
      processState.advanceStatus(AcmeProcessStatus.AccountValid);
      processState.store();
      log.fine("Created new account");
    }
    else
    { 
      Login login=session.login(processState.getAccountLocation(), accountKeyPair);
      account=login.getAccount();
      processState.advanceStatus(AcmeProcessStatus.AccountValid);
      processState.store();
      log.fine("Logged into existing account");
    }
    return account;
  }
  
  private Session establishSession()
    throws AcmeException
  {
    Session session=new Session(providerURI.toString());
    log.fine("Established session: "+session.getMetadata().getJSON().toString());
    return session;
  }
  
  private KeyPair ensureAccountKeyPair()
    throws IOException
          ,KeyStoreException
          ,CertificateException
          ,NoSuchAlgorithmException
          ,UnrecoverableKeyException  
  {
    if (accountKeystoreResource==null)
    { 
      accountKeystoreResource=resolveResource("account.jks");
    }
    log.fine("Account keystore resource: "+accountKeystoreResource);

    if (accountKeystorePassphrase==null)
    { 
      accountKeystorePassphrase=
        (certKeystorePassphrase!=null?certKeystorePassphrase:"");
    }
    
    KeyStore ks = KeyStore.getInstance("pkcs12");
    KeyPair accountKeyPair=null;
    if (accountKeystoreResource.exists())
    { 
      try (InputStream in=accountKeystoreResource.getInputStream())
      { ks.load(in,accountKeystorePassphrase.toCharArray());
      }
      Key key=ks.getKey(accountKeyAlias,accountKeystorePassphrase.toCharArray());
      if (key instanceof PrivateKey) {
        // Get certificate of public key
        X509Certificate cert = (X509Certificate) ks.getCertificate(accountKeyAlias);
        Date expiryDate = cert.getNotAfter();
        log.fine("Account certificate expires on "+new DateToString().toString(expiryDate));
        boolean needsRenewal
          =expiryDate.getTime()-new Date().getTime() < 86400000;
         
        if (needsRenewal)
        { log.fine("Account key needs to be renewed.");
        }
        else
        {
          // Get public key
          PublicKey publicKey = cert.getPublicKey();

          // Return a key pair
          accountKeyPair=new KeyPair(publicKey, (PrivateKey) key);
          log.fine("Read existing account key");
          logKeyPair(accountKeyPair);
          processState.advanceStatus(AcmeProcessStatus.AccountKeyValid);
          processState.store();
        }
        
      }
      else
      { log.warning("Can't use alias "+accountKeyAlias+" as it is not a private key: "+key);
      }
    }
    
    if (accountKeyPair==null)
    { accountKeyPair=establishNewAccountKeyPair();
    }
    return accountKeyPair;
  }

  /**
   * Create a new account keyPair and store it in a fresh keystore.
   */
  private KeyPair establishNewAccountKeyPair()
    throws IOException
      ,KeyStoreException
      ,CertificateException
      ,NoSuchAlgorithmException
      ,UnrecoverableKeyException  
  {
    KeyStore ks = KeyStore.getInstance("pkcs12");
    KeyPair accountKeyPair;
    ks.load(null,accountKeystorePassphrase.toCharArray());
    accountKeyPair=generateAccountKeyPair();
    X509Certificate pkcert
      =CertificateUtils.createTestRootCertificate
        ("CN="+subjectName
        ,Instant.now()
        ,Instant.now().plusSeconds(accountValidity * 86400)
        ,accountKeyPair
        );
    ks.setKeyEntry
      (accountKeyAlias
      ,accountKeyPair.getPrivate()
      ,accountKeystorePassphrase.toCharArray()
      ,new X509Certificate[] { pkcert }
      );
    try (OutputStream out=accountKeystoreResource.getOutputStream())
    { ks.store(out,accountKeystorePassphrase.toCharArray());
    }
    processState.advanceStatus(AcmeProcessStatus.AccountKeyValid);
    processState.store();

    log.fine("Generated new account key");
    logKeyPair(accountKeyPair);
    return accountKeyPair;
  }
  
  @Override
  public void setKeystoreInfo(
    Resource certKeystoreResource,
    String certKeystorePassphrase,
    String certAlias)
  {
    this.certKeystoreResource=certKeystoreResource;
    this.certKeystorePassphrase=certKeystorePassphrase;
    this.certAlias=certAlias;
    
  }
  
  @Override
  public void socketReady()
  {
    log.fine("Socket ready");
    try
    {
      if (pendingAlpn01Challenge!=null)
      { 
        log.fine("Triggering ALPN01 Challenge");
        pendingAlpn01Challenge.trigger();
      }
    }
    catch (AcmeException x)
    { log.log(Level.WARNING,"Exception triggering ALPN01 challenge",x);
    }
  }
  
}
