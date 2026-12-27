package spiralcraft.acmessl;

import org.shredzone.acme4j.util.KeyPairUtils;
import org.shredzone.acme4j.Account;
import org.shredzone.acme4j.AccountBuilder;
import org.shredzone.acme4j.Authorization;
import org.shredzone.acme4j.Identifier;
import org.shredzone.acme4j.Login;
import org.shredzone.acme4j.Order;
import org.shredzone.acme4j.Problem;
import org.shredzone.acme4j.Session;
import org.shredzone.acme4j.Status;
import org.shredzone.acme4j.Certificate;
import org.shredzone.acme4j.challenge.TlsAlpn01Challenge;
import org.shredzone.acme4j.exception.AcmeException;
import org.shredzone.acme4j.exception.AcmeLazyLoadingException;
import org.shredzone.acme4j.exception.AcmeRateLimitedException;
import org.shredzone.acme4j.exception.AcmeServerException;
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
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.UnrecoverableKeyException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;

import javax.net.ssl.KeyManager;
import javax.net.ssl.X509ExtendedKeyManager;

import spiralcraft.pioneer.net.CertManager;
import spiralcraft.time.Scheduler;
import spiralcraft.time.Clock;

import spiralcraft.util.Path;
import spiralcraft.util.string.DateToString;

/**
 * Manages a single ACME renewable certificate for a TLS endpoint 
 */
public class AcmeCertManager
  implements CertManager
{
  private final ClassLog log=ClassLog.getInstance(getClass());
  Level logLevel=Level.FINE;
  private Resource accountKeystoreResource;
  private String accountKeystorePassphrase;
  private String accountContactURI="mailto:acme@example.com";
  
  private Resource httpsKeystoreResource;
  private Resource csrResource;
  private Resource certChainResource;
  private String httpsKeystorePassphrase;
  private String certAlias;
  private String subjectName="test.example.com";
  private int accountValidity=3650;
  private String accountKeyAlias="account";
  private URI providerURI=URI.create("acme://letsencrypt.org/staging");

  private String primaryDomain;
  private String[] domains;
  private String organization;
  
  private class AuthEntry
  {
    String domain;
    TlsAlpn01Challenge challenge;
    Identifier identifier;
    KeyPair keyPair;
    X509Certificate cert;
  }
  
  private final ArrayList<AuthEntry> authEntries = new ArrayList<>();
  
  private Resource processStateResource;
  private AcmeProcessState processState;

  private Login login;
  private Account account;
  private Order order;
  private int renewalWindowDays=30;
  private boolean testingAlwaysRenew;
  
  private int pollIntervalSeconds=3;
  private int orderPollIntervalSeconds=3;
  private boolean active;
  private long httpsKeystoreTimestamp;
  private long renewalWindowStartTime;
  private AcmeKeyManagerWrapper keyManager;
  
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
  
  public void setTestingAlwaysRenew(boolean testingAlwaysRenew)
  { this.testingAlwaysRenew=testingAlwaysRenew;
  }
    
  /**
   * The domain of the certificate is being managed
   * 
   * @param domain
   */
  public void setDomain(String[] domain)
  { this.domains=domain;
  }
  
  public void setOrganization(String organization)
  { this.organization=organization;
  }
  
  public void setLogLevel(Level logLevel)
  { this.logLevel=logLevel;
  }
  
  public void setRenewalWindowDays(int renewalWindowDays)
  { this.renewalWindowDays=renewalWindowDays;
  }
  
  public void setPollIntervalSeconds(int pollIntervalSeconds)
  { this.pollIntervalSeconds=pollIntervalSeconds;
  }
  
  private Resource resolveResource(String localName)
    throws IOException
  { return httpsKeystoreResource.getParent().resolve(Path.create(localName));
  }
  
  @Override
  public void start()
    throws LifecycleException
  { 
    if (this.domains.length==0)
    { throw new LifecycleException("No domains configured in AcmeCertManager");
    }
    this.primaryDomain=this.domains[0];
    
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
    this.active=true;
    new AcmePoller().start();
  }
  
  @Override
  public void stop()
  { this.active=false;
  }  

  private synchronized void update() 
  {
    long time=Clock.instance().approxTimeMillis();
    
    if (processState.getStatus()==AcmeProcessStatus.ChallengeTriggered
       || processState.getStatus()==AcmeProcessStatus.OrderValidated
       || processState.getStatus()==AcmeProcessStatus.OrderExecuted
       )
    {
      if (order==null)
      { 
        log.warning("No order found in process status "+processState.getStatus());
        try
        {
          resetRenewalProcess();
        }
        catch (Exception x)
        { log.severe("Exception resetting renewal process",x);
        }
      }
      else
      {
        if (processState.getNextOrderPollTime()==null 
          || processState.getNextOrderPollTime().getTime()<time
          )
        { 
          if (logLevel.isInfo())
          { log.info("Checking order state in status "+processState.getStatus());
          }
          completeRenewalProcess();
          processState.setNextOrderPollTime(new Date(time+orderPollIntervalSeconds*1000));
          try
          { processState.store();
          }
          catch (IOException x)
          { log.log(Level.WARNING,"Error persisting process state",x);
          }
        }
      }
    }      
    // Check to see if we're waiting for a verification or an order status ready
    //   ChallengeTriggered
    //   OrderValidated / OrderExecuted
    //     update nextOrderCheckTime
    
    try
    { 
      if (processState.getStatus()==AcmeProcessStatus.CertOperational
          && (httpsKeystoreNeedsCheck()
              || couldBeInKeyRenewalWindow()
              )
          )
       { checkExistingCertStatus();
       }
    }
    catch (Exception x)
    { log.log(Level.WARNING,"Error checking certificate status",x);
    }
    

    if (processState.getStatus()==AcmeProcessStatus.CertRenewalRequired)
    { 
      try
      { initiateReorder();
      }
      catch (Exception x)
      { logFailure("Error initiating cert reorder",x);
      }
      
    }
    
    if (processState.getStatus()==AcmeProcessStatus.OrderOpened)
    { triggerChallenges();
    }
  }
  
  private KeyPair generateAccountKeyPair()
    throws IOException
  {
    KeyPair accountKeyPair = KeyPairUtils.createKeyPair(2048);
    return accountKeyPair;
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
      login=ensureAccount(session,accountKeyPair);
      account=login.getAccount();
      ensureDomainKeyPair();
      checkExistingCertStatus();
      
      if (processState.getStatus()==AcmeProcessStatus.CertRenewalRequired)
      { initiateReorder();
      } 
    }
    catch (AcmeException x)
    { throw new IOException("Error running ACME process",x);
    }
      

  }

  
  private void initiateReorder()
    throws AcmeException
    ,IOException
    ,KeyStoreException
    ,CertificateException
    ,NoSuchAlgorithmException
    ,UnrecoverableKeyException
  {

    if (processState.getStatus()==AcmeProcessStatus.CertRenewalRequired)
    { 
      ensureDomainKeyPair();
      ensureOrder();
    }
    
    if (processState.getStatus()==AcmeProcessStatus.OrderOpened)
    { processAuthorizations();
    }
  }
  
  /*
   * Clear any existing order and recheck the cert status to recover from any
   *   inconsistent state.
   */
  private void resetRenewalProcess()
    throws IOException, KeyStoreException, NoSuchAlgorithmException, CertificateException
  { 
    log.warning("Resetting renewal process");
    order=null;
    processState.setOrderLoc(null);
    processState.setStatus(null);
    authEntries.clear();
    checkExistingCertStatus();
  }
  
  /**
   * Polled to complete the renewal process after the order status changes
   *   to valid.
   */
  private void completeRenewalProcess()
  {
    try
    {
      try
      {
        // We may get an exception here if order is no longer valid
        order.update();
      }
      catch (AcmeServerException x)
      {
        if (x.getMessage().startsWith("No order"))
        { 
          log.warning("Existing order not valid, resetting. "
              +processState.getOrderLoc()
              );
          resetRenewalProcess();
          return;
        }
        else
        { 
          log.warning("Exception retrieving order "+x.getProblem().asJSON().toString());
          throw x;
        }
      }
      Status status=order.getStatus();
      if (logLevel.isInfo())
      { log.info("Order status: "+status);
      }
      if (status==Status.INVALID)
      { 
        logOrderFailure();
        resetRenewalProcess();
        return;
      }
      if (processState.getStatus()==AcmeProcessStatus.OrderValidated
          || processState.getStatus()==AcmeProcessStatus.ChallengeTriggered
          )
      { 
        if (status==Status.READY)
        { sendCSR();
        }
        else if (status==Status.PROCESSING || status==Status.VALID)
        { 
          processState.setStatus(AcmeProcessStatus.OrderExecuted);
          processState.store();
        }
        order.update();
        status=order.getStatus();
        if (logLevel.isInfo())
        { log.info("Order status: "+status);
        }
      }
      
      if (processState.getStatus()==AcmeProcessStatus.OrderExecuted)
      {
        if (status==Status.VALID)
        { finalizeOrder();
        }
        else if (status==Status.PROCESSING)
        { log.fine("Order is still processing. Polling until valid");
        }
      
      }
      
    }
    catch (IOException x)
    { logFailure("Caught exception completing cert renewal",x);
    }
    catch (KeyStoreException x)
    { logFailure("Caught exception completing cert renewal",x);
    }
    catch (NoSuchAlgorithmException x)
    { logFailure("Caught exception completing cert renewal",x);
    }
    catch (CertificateException x)
    { logFailure("Caught exception completing cert renewal",x);
    }
    catch (AcmeException x)
    { logFailure("Caught exception completing cert renewal",x);
    }
    catch (UnrecoverableKeyException x)
    { logFailure("Caught exception completing cert renewal",x);
    }

  }

  /**
   * Log why the provider made the order invalid: the order's own error, and
   *   for each domain that is not valid, the error of its challenge. An
   *   error here is logged too, and does not stop the caller.
   */
  private void logOrderFailure()
  {
    try
    {
      Problem orderError=order.getError();
      if (orderError!=null)
      { log.warning("Order failed: "+describeProblem(orderError));
      }

      for (Authorization auth : order.getAuthorizations())
      {
        Status status=auth.getStatus();
        if (status!=Status.VALID)
        {
          TlsAlpn01Challenge challenge
            =auth.findChallenge(TlsAlpn01Challenge.class);
          Problem error=challenge!=null?challenge.getError():null;
          log.warning
            ("Authorization for "+auth.getIdentifier().getDomain()
            +" is "+status+": "
            +(error!=null?describeProblem(error):"no reason given")
            );
        }
      }
    }
    catch (Exception x)
    { logFailure("Error retrieving the reasons of a failed order",x);
    }
  }

  /**
   * Log an exception, with the type of the problem and the time to retry
   *   after when it comes from an answer of the provider
   */
  private void logFailure(String message,Exception x)
  {
    Throwable cause=x;
    while (cause!=null && !(cause instanceof AcmeServerException))
    { cause=cause.getCause();
    }

    if (cause!=null)
    {
      message+=": "+describeProblem(((AcmeServerException) cause).getProblem());
      if (cause instanceof AcmeRateLimitedException)
      {
        Instant retryAfter=((AcmeRateLimitedException) cause).getRetryAfter();
        if (retryAfter!=null)
        { message+=", retry after "+retryAfter;
        }
      }
    }
    log.log(Level.WARNING,message,x,1);
  }

  /**
   * The type and detail of a problem, and those of the problems it is made of
   */
  private static String describeProblem(Problem problem)
  {
    StringBuilder ret=new StringBuilder();
    if (problem.getIdentifier()!=null)
    { ret.append(problem.getIdentifier()).append(" ");
    }
    ret.append(problem.getType());

    String detail
      =problem.getDetail()!=null?problem.getDetail():problem.getTitle();
    if (detail!=null)
    { ret.append(" (").append(detail).append(")");
    }

    for (Problem subproblem : problem.getSubProblems())
    { ret.append("; ").append(describeProblem(subproblem));
    }
    return ret.toString();
  }

  private void finalizeOrder() 
    throws IOException
      , UnrecoverableKeyException
      , KeyStoreException
      , NoSuchAlgorithmException
      , CertificateException
  {
    Certificate cert=order.getCertificate();
    if (logLevel.isFine())
    { log.fine("Got cert "+cert);
    }
    List<X509Certificate> chain = cert.getCertificateChain();
    if (certChainResource==null)
    { 
      certChainResource
        =resolveResource(primaryDomain+".chain.crt");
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
  
  private void processAuthorizations() 
    throws IOException
          , KeyStoreException
          , NoSuchAlgorithmException
          , CertificateException
          , AcmeException
  {
    boolean allValid=true;
    List<Authorization> authorizations=order.getAuthorizations();
    for (Authorization auth : authorizations) 
    {
      if (logLevel.isFine())
      { log.fine(auth.getJSON().toString());
      }
      if (auth.getStatus() != Status.VALID) 
      {
        allValid=false;
        TlsAlpn01Challenge challenge = auth.findChallenge(TlsAlpn01Challenge.class);
        AuthEntry entry = new AuthEntry();
        entry.domain = auth.getIdentifier().getDomain();
        entry.identifier = auth.getIdentifier();
        byte[] acmeValidation = challenge.getAcmeValidation();
        entry.keyPair = KeyPairUtils.createKeyPair(2048);
        entry.cert = CertificateUtils
          .createTlsAlpn01Certificate(entry.keyPair,entry.identifier,acmeValidation);
        entry.challenge=challenge;
        authEntries.add(entry);
        if (this.keyManager!=null)
        {
          this.keyManager.addAcmeEntry
            (auth.getIdentifier().getDomain(),entry.identifier,entry.keyPair,entry.cert);
        }
        if (logLevel.isFine())
        { log.fine("Prepared alpn01 challenge: domain="+entry.domain+" id="+entry.identifier);
        }
      }
    }
    
    if (authorizations.size()>0)
    {
      if (allValid)
      { 
        if (logLevel.isFine())
        { log.fine("All authorizations are valid");
        }
        processState.setStatus(AcmeProcessStatus.OrderValidated);
        processState.store();
      }
      else
      { 
        if (logLevel.isFine())
        { log.fine("Some authorizations require validation");
        }
      }
    }
  }

  private void sendCSR() 
    throws KeyStoreException
    , NoSuchAlgorithmException
    , CertificateException
    , IOException
    , AcmeException
    , UnrecoverableKeyException
  {
    byte[] csr=prepareDomainCSR(domains);
    if (logLevel.isFine())
    { log.fine("Sending CSR");
    }
    order.execute(csr);
    processState.setStatus(AcmeProcessStatus.OrderExecuted);
    processState.store();
  }

  /**
   * Ensure that theres an open order or we create one for our domain
   * @throws AcmeException
   * @throws IOException 
   */
  private void ensureOrder() 
    throws AcmeException
         , IOException
  {
    if (processState.getOrderLoc()!=null)
    { 
      order=login.bindOrder(processState.getOrderLoc());
      if (order!=null)
      { 
        if (logLevel.isFine())
        { log.fine("Existing order found for "+processState.getOrderLoc());
        }
      }
    }
    Status orderStatus=null;
    try
    { 
      if (order!=null)
      { orderStatus=order.getStatus();
      }
    }
    catch (AcmeLazyLoadingException x)
    { 
      log.log(Level.FINE,"Caught exception retrieving order status: "+x.getCause());
      log.log(Level.FINE,"Not using existing order because it could be old");
      order=null;
      
    }
    
    // Make sure the existing order wasn't executed against a previous CSR/keypair
    if (   (processState.getStatus().compareTo(AcmeProcessStatus.OrderExecuted)<1
           || processState.getStatus()==AcmeProcessStatus.CertRenewalRequired
           )
        && (orderStatus==Status.VALID
            || orderStatus==Status.PROCESSING
            || orderStatus==Status.INVALID
           )
       )
    { 
      log.fine("Not using existing order- it was executed against a prior CSR/KEY");
      order=null;
    }
        
    if (order==null)
    {
      order = account.newOrder()
        .domains(domains)
        .create();
      authEntries.clear();
      processState.setOrderLoc(order.getLocation());
      if (logLevel.isFine())
      { log.fine("Created new order");
      }
    }
    if (logLevel.isFine())
    { log.fine("Using order "+order.getJSON().toString());
    }
    processState.setStatus(AcmeProcessStatus.OrderOpened);
    processState.store();
  }
  
  /**
   * Indicate whether the https keystore may have changed since we last checked it 
   */
  private boolean httpsKeystoreNeedsCheck()
    throws IOException
  {
    return httpsKeystoreTimestamp==0
        || !httpsKeystoreResource.exists()
        || httpsKeystoreResource.getLastModified()!=httpsKeystoreTimestamp;
  }
  
  /**
   * Indicate whether we're in the key renewal window or we don't know what it
   *   is yet.
   */
  private boolean couldBeInKeyRenewalWindow()
  { 
    return Clock.instance().approxTimeMillis()>=this.renewalWindowStartTime
      || testingAlwaysRenew;
  }
  
  private boolean isSelfSigned(X509Certificate cert)
  {
    Principal issuerDN=cert.getIssuerX500Principal();
    Principal subjectDN=cert.getSubjectX500Principal();
    if (logLevel.isFine())
    { log.fine("Issuer: "+issuerDN.getName()+"  Subject: "+subjectDN.getName());
    }
    if (issuerDN.equals(subjectDN))
    { 
      if (logLevel.isFine())
      { log.fine("Self-signed cert");
      }
      return true;
    }
    return false;
  }
  
  private void checkExistingCertStatus() 
      throws KeyStoreException
            , NoSuchAlgorithmException
            , CertificateException
            , IOException
  { 
    X509Certificate cert = null;
    boolean inRenewalWindow = false;
    boolean selfSigned = false;
    if (httpsKeystoreResource.exists())
    {
      KeyStore ks = readHttpsKeystore();
      cert = (X509Certificate) ks.getCertificate(certAlias);
      if (cert==null)
      { log.info("No certificate associated with alias '"+certAlias+"'");
      }
      else if (isSelfSigned(cert))
      { selfSigned=true;
      }
      else
      {
        Date expiryDate = cert.getNotAfter();
        if (logLevel.isInfo())
        { log.info("HTTPS certificate expires on "+new DateToString().toString(expiryDate));
        }
        this.renewalWindowStartTime=expiryDate.getTime() - (renewalWindowDays * 86400000l);
        inRenewalWindow
          =Clock.instance().approxTimeMillis() >= this.renewalWindowStartTime;
        if (inRenewalWindow)
        { 
          if (logLevel.isInfo())
          { log.info("HTTPS certificate within "+renewalWindowDays+" day renewal window");
          }
        }
      }
    }
    
    if (testingAlwaysRenew)
    { log.fine("Triggering renewal because testingAlwaysRenew==true");
    }
    if (selfSigned || inRenewalWindow || cert==null || testingAlwaysRenew)
    { 
      processState.setStatus(AcmeProcessStatus.CertRenewalRequired);
      processState.store();
    }
    else
    { 
      if (logLevel.isInfo())
      { log.info("HTTPS certificate is valid and operational");
      }
      processState.setStatus(AcmeProcessStatus.CertOperational);
      processState.store();
    
    }
    
  }
  
  private KeyStore readHttpsKeystore() 
      throws KeyStoreException
        , IOException
        , NoSuchAlgorithmException
        , CertificateException
  {
    KeyStore ks = KeyStore.getInstance("pkcs12");
    try (InputStream in=httpsKeystoreResource.getInputStream())
    { 
      ks.load(in,this.httpsKeystorePassphrase.toCharArray());
      this.httpsKeystoreTimestamp=httpsKeystoreResource.getLastModified();
    }
    return ks;
  }
  
  /**
   * Import the certificate chain into the keystore, replacing the self-signed entry
   * 
   * @param chain
   * @throws KeyStoreException
   * @throws IOException
   * @throws NoSuchAlgorithmException
   * @throws CertificateException
   * @throws UnrecoverableKeyException
   */
  private void importDomainCertChain(List<X509Certificate> chain) 
    throws KeyStoreException
          , IOException
          , NoSuchAlgorithmException
          , CertificateException
          , UnrecoverableKeyException
  {
    KeyStore ks = readHttpsKeystore();
    PrivateKey key
      = (PrivateKey) ks.getKey(certAlias,httpsKeystorePassphrase.toCharArray());
    X509Certificate[] certArray=new X509Certificate[chain.size()];
    chain.toArray(certArray);
    ks.setKeyEntry
      (certAlias, key, httpsKeystorePassphrase.toCharArray(), certArray);
    try (OutputStream out=httpsKeystoreResource.getOutputStream())
    { ks.store(out,httpsKeystorePassphrase.toCharArray());
    }
    processState.setStatus(AcmeProcessStatus.CertOperational);
    processState.store();

    if (logLevel.isInfo())
    { 
      log.info("Imported CA signed certificate chain into keystore");
      log.info("ACME SSL certificate renewal complete");
    }
    
    if (keyManager!=null)
    { 
      keyManager.setPrivateKey(certAlias,key);
      keyManager.setCertificateChain(certAlias, certArray);
    }

  }


  
  /**
   * Prepare a new CSR and store it in a file
   * 
   * @param domain
   * @return
   * @throws IOException
   * @throws KeyStoreException
   * @throws NoSuchAlgorithmException
   * @throws CertificateException
   */
  private byte[] prepareDomainCSR(String[] domains)
    throws IOException
           , KeyStoreException
           , NoSuchAlgorithmException
           , CertificateException
           , UnrecoverableKeyException
  {
    KeyPair domainKeyPair = ensureDomainKeyPair();

    CSRBuilder csrb = new CSRBuilder();
    csrb.addDomains(domains);
    if (organization!=null)
    { csrb.setOrganization(organization);
    }
    csrb.sign(domainKeyPair);
    byte[] csr = csrb.getEncoded();
    
    if (csrResource==null)
    { csrResource=resolveResource(primaryDomain+".csr");
    }
    
    
    try (OutputStreamWriter out
          =new OutputStreamWriter(csrResource.getOutputStream())
        )
    { csrb.write(out);
    }
    
    if (logLevel.isFine())
    { 
      StringWriter out=new StringWriter();
      csrb.write(out);
      out.close();
      log.fine("Generated CSR: "+out.toString());
    }
    return csr;
    
  }
  

  private KeyPair ensureDomainKeyPair() 
        throws KeyStoreException
             , NoSuchAlgorithmException
             , CertificateException
             , IOException
             , UnrecoverableKeyException
  {
    KeyPair domainKeyPair=null;
    if (httpsKeystoreResource.exists())
    {
      KeyStore keyStore=readHttpsKeystore();
      PrivateKey privateKey=(PrivateKey) keyStore.getKey(certAlias,httpsKeystorePassphrase.toCharArray());
      X509Certificate cert=(X509Certificate) keyStore.getCertificate(certAlias);
      if (privateKey!=null && cert!=null)
      { 
        domainKeyPair=new KeyPair(cert.getPublicKey(),privateKey);
        if (logLevel.isFine())
        { log.fine("Using existing keypair for alias '"+certAlias+"'");
        }
      }
      
    }
    
    if (domainKeyPair==null)
    {
      if (logLevel.isInfo())
      { log.info("Generating new keypair for alias '"+certAlias+"'");
      }
      domainKeyPair=KeyPairUtils.createKeyPair(2048);
      storeDomainKeyPair(domainKeyPair);
    }
    return domainKeyPair;
  }
    
  /**
   * Write the domain keypair to a self-signed entry in the keystore, creating
   *   the keystore if there is none
   * 
   * @param domainKeyPair
   * @throws KeyStoreException
   * @throws NoSuchAlgorithmException
   * @throws CertificateException
   * @throws IOException
   */
  private void storeDomainKeyPair(KeyPair domainKeyPair) 
    throws KeyStoreException
         , NoSuchAlgorithmException
         , CertificateException
         , IOException
  {
    KeyStore ks;
    if (httpsKeystoreResource.exists())
    { ks = readHttpsKeystore();
    }
    else
    {
      ks = KeyStore.getInstance("pkcs12");
      ks.load(null,httpsKeystorePassphrase.toCharArray());
    }
    String subject="CN="+primaryDomain;
    if (organization!=null)
    { subject+=", O=\""+organization+"\"";
    }
    X509Certificate pkcert
      =CertificateUtils.createTestRootCertificate
        (subject
        ,Instant.now()
        ,Instant.now().plusSeconds(accountValidity * 86400)
        ,domainKeyPair
        );
    ks.setKeyEntry
      (certAlias
      ,domainKeyPair.getPrivate()
      ,httpsKeystorePassphrase.toCharArray()
      ,new X509Certificate[] { pkcert }
      );
    try (OutputStream out=httpsKeystoreResource.getOutputStream())
    { ks.store(out,httpsKeystorePassphrase.toCharArray());
    }
    if (logLevel.isInfo())
    { log.info("Created new self-signed keypair for alias '"+certAlias+"'");
    }
  }
  
  /**
   * Wrap the default KeyManager, adding capability to return the ALPN certificate
   *   when the alpn01 protocol is negotiated.
   */
  @Override
  public KeyManager decorateKeyManager(KeyManager keyManager)
  {
    if (keyManager instanceof X509ExtendedKeyManager)
    { 
      AcmeKeyManagerWrapper kmw 
        =new AcmeKeyManagerWrapper((X509ExtendedKeyManager) keyManager,this);
      for (AuthEntry entry: authEntries)
      { kmw.addAcmeEntry(entry.domain,entry.identifier,entry.keyPair,entry.cert);
      }
      this.keyManager=kmw;
      return kmw;
    }
    else
    { return keyManager;
    }
  }
  
  /** 
   * Ensures that a provider account exists for our accountKeyPair. Create one
   *   or login to an existing one.
   * 
   * @param session
   * @param accountKeyPair
   * @return
   * @throws AcmeException
   * @throws IOException
   */
  private Login ensureAccount(Session session,KeyPair accountKeyPair)
    throws AcmeException,IOException
  {
    Login login=null;
    if (processState.getStatus().compareTo(AcmeProcessStatus.AccountValid)<0)
    {
      login=new AccountBuilder()
          .addContact(accountContactURI)
          .agreeToTermsOfService()
          .useKeyPair(accountKeyPair)
          .createLogin(session);
      Account account=login.getAccount();
      URL accountLocationUrl = account.getLocation();
      processState.setAccountLocation(accountLocationUrl);
      processState.advanceStatus(AcmeProcessStatus.AccountValid);
      processState.store();
      log.info("Created new ACME account");
    }
    else if (processState.getAccountLocation()!=null)
    {
      login=session.login(processState.getAccountLocation(), accountKeyPair);
      account=login.getAccount();
      processState.advanceStatus(AcmeProcessStatus.AccountValid);
      processState.store();
      if (logLevel.isFine())
      { log.fine("Logged into existing account");
      }
    }
    return login;
    
  }
  
  /**
   * Establish a new session with the provider
   * 
   * @return
   * @throws AcmeException
   */
  private Session establishSession()
    throws AcmeException
  {
    Session session=new Session(providerURI.toString());
    if (logLevel.isFine())
    { log.fine("Established session: "+session.getMetadata().getJSON().toString());
    }
    return session;
  }
  
  /**
   * Make sure that an account keypair exists that hasn't expired. Create one if
   *   needed.
   *   
   * @return
   * @throws IOException
   * @throws KeyStoreException
   * @throws CertificateException
   * @throws NoSuchAlgorithmException
   * @throws UnrecoverableKeyException
   */
  private KeyPair ensureAccountKeyPair()
    throws IOException
          ,KeyStoreException
          ,CertificateException
          ,NoSuchAlgorithmException
          ,UnrecoverableKeyException  
  {
    if (accountKeystoreResource==null)
    { accountKeystoreResource=resolveResource("account.jks");
    }
    
    if (logLevel.isFine())
    { log.fine("Account keystore resource: "+accountKeystoreResource);
    }

    if (accountKeystorePassphrase==null)
    { 
      accountKeystorePassphrase=
        (httpsKeystorePassphrase!=null?httpsKeystorePassphrase:"");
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
        if (logLevel.isInfo())
        { log.fine("Account certificate expires on "+new DateToString().toString(expiryDate));
        }
        boolean needsRenewal
          =expiryDate.getTime()-new Date().getTime() < 86400000l;
         
        if (needsRenewal)
        { 
          if (logLevel.isInfo())
          { log.fine("Account key needs to be renewed.");
          }
        }
        else
        {
          // Get public key
          PublicKey publicKey = cert.getPublicKey();

          // Return a key pair
          accountKeyPair=new KeyPair(publicKey, (PrivateKey) key);
          if (logLevel.isFine())
          { log.fine("Read existing account key");
          }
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
    
    if (logLevel.isFine())
    { log.fine("Generated new account key");
    }
    return accountKeyPair;
  }

  /**
   * Used by server to provide the location/passphrase for the keystore
   */
  @Override
  public void setKeystoreInfo(
    Resource httpsKeystoreResource,
    String httpsKeystorePassphrase,
    String certAlias)
  {
    this.httpsKeystoreResource=httpsKeystoreResource;
    this.httpsKeystorePassphrase=httpsKeystorePassphrase;
    this.certAlias=certAlias;
    
  }
  
  /**
   * Called when the server is accepting connections, at which time the challenge
   *   can be triggered.
   */
  @Override
  public void socketReady()
  {
    if (logLevel.isFine())
    { log.fine("Socket ready");
    }
    triggerChallenges();
  }

  public void triggerChallenges()
  {
    try
    {
      for (AuthEntry entry: authEntries)
      {
        if (logLevel.isFine())
        { log.fine("Triggering ALPN01 Challenge for "+entry.domain);
        }
        entry.challenge.trigger();
      }
      if (!authEntries.isEmpty())
      {
        processState.setStatus(AcmeProcessStatus.ChallengeTriggered);
        processState.store();
      }

    }
    catch (AcmeException x)
    { logFailure("Exception triggering ALPN01 challenge",x);
    }
    catch (IOException x)
    { log.log(Level.WARNING,"Exception storing AcmeProcessState",x);
    }

  }
  
  class AcmePoller
    implements Runnable
  {
    public void start()
    { Scheduler.instance().scheduleIn(this, pollIntervalSeconds * 1000);
    }
    
    @Override
    public void run()
    { 
      if (!active)
      { return;
      }
      try
      { update();
      }
      catch (Exception x)
      { logFailure("Error running ACME polling cycle",x);
      }
      finally
      { Scheduler.instance().scheduleIn(this, pollIntervalSeconds * 1000);
      }
    }
  }

  @Override
  public String[] getDomains()
  { return domains;
  }
}

