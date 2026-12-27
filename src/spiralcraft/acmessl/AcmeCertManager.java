package spiralcraft.acmessl;

import org.shredzone.acme4j.util.KeyPairUtils;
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
import org.shredzone.acme4j.exception.AcmeNetworkException;
import org.shredzone.acme4j.exception.AcmeRateLimitedException;
import org.shredzone.acme4j.exception.AcmeRetryAfterException;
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
import java.util.HashSet;
import java.util.List;

import javax.net.ssl.KeyManager;
import javax.net.ssl.X509ExtendedKeyManager;

import spiralcraft.pioneer.net.CertManager;
import spiralcraft.time.Scheduler;
import spiralcraft.time.Clock;

import spiralcraft.util.Path;
import spiralcraft.util.string.DateToString;

/**
 * <p>Manages a single ACME renewable certificate for a TLS endpoint
 * </p>
 *
 * <p>Starting makes sure that there is a certificate to serve, self-signed if
 *   need be, and does not contact the provider. Once the socket is ready a
 *   poller does the rest: it checks the certificate, and when it needs renewal
 *   makes an attempt to obtain one.
 * </p>
 *
 * <p>An attempt that fails, at any step and for any reason, is dropped, and
 *   another is made after a back-off (see AcmeProcessState), which a restart
 *   does not shorten. Deleting the state file and restarting does.
 * </p>
 */
public class AcmeCertManager
  implements CertManager
{
  private static final long ATTEMPT_LIMIT_MS=10*60000;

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
  
  private Resource processStateResource;
  private AcmeProcessState processState;

  private Login login;

  /**
   * The order of the attempt in progress, or null when there is none
   */
  private Order order;
  private long attemptStartTime;
  private int renewalWindowDays=30;
  private boolean testingAlwaysRenew;
  
  private int pollIntervalSeconds=3;
  private int orderPollIntervalSeconds=3;
  private volatile AcmePoller poller;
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
    this.order=null;
  }
  
  @Override
  public void stop()
  {
    AcmePoller poller=this.poller;
    this.poller=null;
    if (poller!=null)
    { Scheduler.instance().cancel(poller);
    }
  }  

  /**
   * One step of the poller: move the order in progress forward, or see whether
   *   the certificate needs renewal and an attempt is due. Every failure of an
   *   attempt comes out here.
   */
  private synchronized void update() 
  {
    try
    {
      long time=Clock.instance().approxTimeMillis();
      if (order!=null)
      {
        if (isDue(processState.getNextOrderPollTime(),time))
        { advanceOrder(time);
        }
      }
      else if (processState.getStatus()==AcmeProcessStatus.CertOperational)
      {
        if (httpsKeystoreNeedsCheck() || couldBeInKeyRenewalWindow())
        { checkExistingCertStatus();
        }
      }
      else if (isDue(processState.getNextAttemptTime(),time))
      { startAttempt(time);
      }
    }
    catch (Throwable x)
    { attemptFailed("Error renewing certificate",x);
    }
  }

  private boolean isDue(Date due,long time)
  { return due==null || due.getTime()<=time;
  }

  /**
   * Begin an attempt to obtain a certificate, unless the keystore has a good
   *   one by now
   */
  private void startAttempt(long time)
    throws AcmeException
      , IOException
      , KeyStoreException
      , CertificateException
      , NoSuchAlgorithmException
      , UnrecoverableKeyException
  {
    attemptStartTime=time;
    processState.setNextOrderPollTime(null);
    checkExistingCertStatus();
    if (processState.getStatus()!=AcmeProcessStatus.CertOperational)
    { 
      login();
      ensureDomainKeyPair();
      openOrder();
    }
  }

  /**
   * End the attempt in progress, and set the time of the next one
   *
   * @param x What was thrown, or null when the reason is already logged
   */
  private void attemptFailed(String message,Throwable x)
  {
    if (x!=null)
    { logFailure(message,x);
    }
    order=null;
    login=null;

    AcmeServerException refusal=findServerException(x);
    processState.failed
      (refusal instanceof AcmeRateLimitedException
      ?((AcmeRateLimitedException) refusal).getRetryAfter()
      :null
      );
    storeProcessState();
    log.warning
      ("Failed attempts to obtain a certificate: "
      +processState.getFailureCount()
      +". Next attempt at "+processState.getNextAttemptTime()
      +", or on a restart after deleting "+processStateResource.getURI()
      );
  }

  /**
   * Keep the process state for the next start. An attempt goes on without it.
   */
  private void storeProcessState()
  {
    try
    { processState.store();
    }
    catch (Exception x)
    { log.log(Level.WARNING,"Error persisting process state",x);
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
    ensureDomainKeyPair();
    checkExistingCertStatus();
  }

  /**
   * Move the order in progress forward, by its status at the provider
   */
  private void advanceOrder(long time)
    throws AcmeException
      , IOException
      , KeyStoreException
      , CertificateException
      , NoSuchAlgorithmException
      , UnrecoverableKeyException
  {
    long limit=attemptStartTime+ATTEMPT_LIMIT_MS;
    if (time>limit)
    { 
      log.warning
        ("Order not complete after "+(ATTEMPT_LIMIT_MS/60000)+" minutes, in "
        +"status "+order.getStatus()
        );
      attemptFailed(null,null);
      return;
    }
    
    long nextPoll=time+orderPollIntervalSeconds*1000;
    try
    { order.update();
    }
    catch (AcmeRetryAfterException x)
    {
      // The order was updated nonetheless
      nextPoll=Math.max(nextPoll,x.getRetryAfter().toEpochMilli());
    }
    processState.setNextOrderPollTime(new Date(Math.min(nextPoll,limit+1)));

    Status status=order.getStatus();
    if (logLevel.isInfo())
    { log.info("Order status: "+status);
    }
    switch (status)
    {
      case INVALID:
        logOrderFailure();
        processState.setOrderLoc(null);
        attemptFailed(null,null);
        break;
      case READY:
        if (processState.getStatus()!=AcmeProcessStatus.OrderExecuted)
        { sendCSR();
        }
        break;
      case VALID:
        finalizeOrder();
        break;
      default:
        log.fine("Polling until the order is ready or valid");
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
  private void logFailure(String message,Throwable x)
  {
    AcmeServerException refusal=findServerException(x);
    if (refusal!=null)
    {
      message+=": "+describeProblem(refusal.getProblem());
      if (refusal instanceof AcmeRateLimitedException)
      {
        Instant retryAfter=((AcmeRateLimitedException) refusal).getRetryAfter();
        if (retryAfter!=null)
        { message+=", retry after "+retryAfter;
        }
      }
    }
    log.log(Level.WARNING,message,x,1);
  }

  /**
   * The provider's refusal an exception comes from, or null for none
   */
  private static AcmeServerException findServerException(Throwable x)
  {
    while (x!=null && !(x instanceof AcmeServerException))
    { x=x.getCause();
    }
    return (AcmeServerException) x;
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
    if (cert==null)
    { throw new IOException("No certificate in valid order "+order.getLocation());
    }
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
  
  /**
   * Answer the challenge of each domain that is not authorized yet, and tell
   *   the provider to try it
   */
  private void triggerChallenges()
    throws IOException
          , AcmeException
  {
    ArrayList<TlsAlpn01Challenge> challenges=new ArrayList<>();
    for (Authorization auth : order.getAuthorizations())
    {
      if (logLevel.isFine())
      { log.fine(auth.getJSON().toString());
      }
      if (auth.getStatus() != Status.VALID) 
      {
        Identifier identifier=auth.getIdentifier();
        TlsAlpn01Challenge challenge = auth.findChallenge(TlsAlpn01Challenge.class);
        if (challenge==null)
        {
          throw new AcmeException
            ("Provider offers no "+TlsAlpn01Challenge.TYPE+" challenge for "
            +identifier.getDomain()
            );
        }
        KeyPair keyPair = KeyPairUtils.createKeyPair(2048);
        X509Certificate cert = CertificateUtils
          .createTlsAlpn01Certificate(keyPair,identifier,challenge.getAcmeValidation());
        if (this.keyManager!=null)
        { this.keyManager.addAcmeEntry(identifier.getDomain(),identifier,keyPair,cert);
        }
        challenges.add(challenge);
        if (logLevel.isFine())
        { log.fine("Prepared alpn01 challenge: id="+identifier);
        }
      }
    }
    
    for (TlsAlpn01Challenge challenge : challenges)
    { challenge.trigger();
    }
    processState.setStatus(AcmeProcessStatus.ChallengeTriggered);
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
    storeProcessState();
  }

  /**
   * Take up the order an earlier attempt left, or make one, and start on what
   *   its status calls for
   */
  private void openOrder()
    throws AcmeException
         , IOException
  {
    order=findSavedOrder();
    if (order==null)
    {
      order = login.getAccount().newOrder()
        .domains(domains)
        .create();
      processState.setOrderLoc(order.getLocation());
      if (logLevel.isFine())
      { log.fine("Created new order");
      }
    }
    if (logLevel.isFine())
    { log.fine("Using order "+order.getJSON().toString());
    }

    // Saved before anything else, so an attempt that fails from here on leaves
    //   the order to the next one
    processState.setStatus(AcmeProcessStatus.OrderOpened);
    storeProcessState();
    switch (order.getStatus())
    {
      case READY:
        processState.setStatus(AcmeProcessStatus.OrderValidated);
        break;
      case PROCESSING:
      case VALID:
        processState.setStatus(AcmeProcessStatus.OrderExecuted);
        break;
      default:
        triggerChallenges();
    }
    storeProcessState();
  }
  
  /**
   * The order an earlier attempt left, or null when there is none that can be
   *   used. One that is complete holds a certificate that was not stored.
   */
  private Order findSavedOrder()
    throws AcmeException
  {
    if (processState.getOrderLoc()==null)
    { return null;
    }
    Order saved=login.bindOrder(processState.getOrderLoc());
    try
    {
      HashSet<Identifier> identifiers=new HashSet<>();
      for (String domain : domains)
      { identifiers.add(Identifier.dns(domain));
      }
      if (saved.getStatus()!=Status.INVALID
          && identifiers.equals(new HashSet<>(saved.getIdentifiers()))
          )
      {
        if (logLevel.isFine())
        { log.fine("Existing order found for "+processState.getOrderLoc());
        }
        return saved;
      }
    }
    catch (AcmeLazyLoadingException x)
    {
      if (isTransient(x.getCause()))
      { throw x;
      }
      logFailure("Existing order is lost",x);
    }
    processState.setOrderLoc(null);
    return null;
  }

  /**
   * Whether an error says nothing of what was asked for, only that the provider
   *   could not answer now
   */
  private boolean isTransient(Throwable x)
  {
    return x instanceof AcmeNetworkException
      || x instanceof AcmeRateLimitedException
      || ( x instanceof AcmeServerException
           && ((AcmeServerException) x).getType().toString()
               .endsWith(":serverInternal")
         );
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
      storeProcessState();
    }
    else
    { 
      if (logLevel.isInfo())
      { log.info("HTTPS certificate is valid and operational");
      }
      processState.succeeded();
      storeProcessState();
    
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
    if (key==null
        || !chain.get(0).getPublicKey().equals
              (ks.getCertificate(certAlias).getPublicKey())
        )
    {
      // The keystore was replaced after the order was made
      processState.setOrderLoc(null);
      throw new KeyStoreException
        ("The certificate is not for the key of alias '"+certAlias+"'");
    }
    X509Certificate[] certArray=new X509Certificate[chain.size()];
    chain.toArray(certArray);
    ks.setKeyEntry
      (certAlias, key, httpsKeystorePassphrase.toCharArray(), certArray);
    try (OutputStream out=httpsKeystoreResource.getOutputStream())
    { ks.store(out,httpsKeystorePassphrase.toCharArray());
    }
    order=null;
    login=null;
    processState.succeeded();
    storeProcessState();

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
      this.keyManager=kmw;
      return kmw;
    }
    else
    { return keyManager;
    }
  }
  
  /** 
   * Log in to the provider with our account key. The provider answers a key it
   *   knows with its account, and makes an account for one it does not, so a
   *   key that was replaced is no obstacle.
   * 
   * @throws AcmeException
   * @throws IOException
   */
  private void login()
    throws AcmeException
      ,IOException
      ,KeyStoreException
      ,CertificateException
      ,NoSuchAlgorithmException
      ,UnrecoverableKeyException
  {
    login=new AccountBuilder()
        .addContact(accountContactURI)
        .agreeToTermsOfService()
        .useKeyPair(ensureAccountKeyPair())
        .createLogin(establishSession());
    processState.setAccountLocation(login.getAccountLocation());
    if (logLevel.isFine())
    { log.fine("Logged into account "+login.getAccountLocation());
    }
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
   * Called when the server is accepting connections, at which time challenges
   *   can be answered. Starts the poller.
   */
  @Override
  public synchronized void socketReady()
  {
    if (logLevel.isFine())
    { log.fine("Socket ready");
    }
    if (poller==null)
    {
      poller=new AcmePoller();
      poller.schedule();
    }
  }

  class AcmePoller
    implements Runnable
  {
    private void schedule()
    { Scheduler.instance().scheduleIn(this, pollIntervalSeconds * 1000);
    }
    
    @Override
    public void run()
    { 
      if (poller!=this)
      { return;
      }
      try
      { update();
      }
      finally
      {
        if (poller==this)
        { schedule();
        }
      }
    }
  }

  @Override
  public String[] getDomains()
  { return domains;
  }
}

