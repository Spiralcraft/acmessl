package spiralcraft.acmessl;

import org.shredzone.acme4j.util.KeyPairUtils;
import org.shredzone.acme4j.Account;
import org.shredzone.acme4j.AccountBuilder;
import org.shredzone.acme4j.Session;
import org.shredzone.acme4j.exception.AcmeException;
import org.shredzone.acme4j.util.CertificateUtils;

import spiralcraft.log.ClassLog;
import spiralcraft.vfs.Resource;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.StringWriter;
import java.net.URI;
import java.net.URL;
import java.security.cert.Certificate;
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
import java.time.Instant;


import spiralcraft.pioneer.net.CertManager;
import spiralcraft.util.Path;

public class AcmeCertManager
  implements CertManager
{
  private final ClassLog log=ClassLog.getInstance(getClass());
  
  private Resource accountKeystoreResource;
  private String accountKeystorePassphrase;
  private Resource accountURLResource;
  private String accountContactURI="mailto:acme@example.com";
  
  private Resource certKeystoreResource;
  private String certKeystorePassphrase;
  private String certAlias;
  private String subjectName="test.example.com";
  private int accountValidity=365;
  private String accountKeyAlias="account";
  private URI providerURI=URI.create("acme://letsencrypt.org/staging");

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
    KeyPair accountKeypair=ensureAccountKeypair();
    try
    {
      Account account=ensureAccount(accountKeypair);
    
    }
    catch (AcmeException x)
    { throw new IOException("Error accessing account",x);
    }

  }
  
  private Account ensureAccount(KeyPair accountKeypair)
    throws AcmeException,IOException
  {
    if (accountURLResource==null)
    { 
      accountURLResource=certKeystoreResource
        .getParent().resolve(Path.create("account.url"));
    }
    
    Session session=establishSession();
    Account account=new AccountBuilder()
        .addContact(accountContactURI)
        .agreeToTermsOfService()
        .useKeyPair(accountKeypair)
        .create(session);
    URL accountLocationUrl = account.getLocation();
    log.fine("Account URL: "+accountLocationUrl);
    try (OutputStream out=accountURLResource.getOutputStream())
    { 
      out.write(accountLocationUrl.toString().getBytes("UTF8"));
      out.flush();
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
  
  private KeyPair ensureAccountKeypair()
    throws IOException
          ,KeyStoreException
          ,CertificateException
          ,NoSuchAlgorithmException
          ,UnrecoverableKeyException  
  {
    if (accountKeystoreResource==null)
    { 
      accountKeystoreResource=certKeystoreResource
        .getParent().resolve(Path.create("account.jks"));
    }
    log.fine("Account keystore resource: "+accountKeystoreResource);

    if (accountKeystorePassphrase==null)
    { 
      accountKeystorePassphrase=
        (certKeystorePassphrase!=null?certKeystorePassphrase:"");
    }
    
    KeyStore ks = KeyStore.getInstance("pkcs12");
    KeyPair accountKeypair;
    if (accountKeystoreResource.exists())
    { 
      try (InputStream in=accountKeystoreResource.getInputStream())
      { ks.load(in,accountKeystorePassphrase.toCharArray());
      }
      Key key=ks.getKey(accountKeyAlias,accountKeystorePassphrase.toCharArray());
      if (key instanceof PrivateKey) {
        // Get certificate of public key
        Certificate cert = ks.getCertificate(accountKeyAlias);

        // Get public key
        PublicKey publicKey = cert.getPublicKey();

        // Return a key pair
        accountKeypair=new KeyPair(publicKey, (PrivateKey) key);
        log.fine("Read existing account key");
        logKeyPair(accountKeypair);
      }
      else
      { 
        throw new IllegalArgumentException
         ("Alias "+accountKeyAlias+" is not a private key: "+key);
      }
    }
    else
    { 
      ks.load(null,accountKeystorePassphrase.toCharArray());
      accountKeypair=generateAccountKeyPair();
      X509Certificate pkcert
        =CertificateUtils.createTestRootCertificate
          ("CN="+subjectName
          ,Instant.now()
          ,Instant.now().plusSeconds(accountValidity * 86400)
          ,accountKeypair
          );
      ks.setKeyEntry
        (accountKeyAlias
        ,accountKeypair.getPrivate()
        ,accountKeystorePassphrase.toCharArray()
        ,new X509Certificate[] { pkcert }
        );
      try (OutputStream out=accountKeystoreResource.getOutputStream())
      { ks.store(out,accountKeystorePassphrase.toCharArray());
      }
      log.fine("Generated new account key");
      logKeyPair(accountKeypair);
    }
    return accountKeypair;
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
  
}
