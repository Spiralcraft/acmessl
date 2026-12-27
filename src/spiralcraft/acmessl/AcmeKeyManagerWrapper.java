package spiralcraft.acmessl;

import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;

import javax.net.ssl.ExtendedSSLSession;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.X509ExtendedKeyManager;

import org.shredzone.acme4j.Identifier;

import spiralcraft.log.ClassLog;
import spiralcraft.log.Level;
import spiralcraft.util.ArrayUtil;
import spiralcraft.util.string.ByteArrayToHex;

public class AcmeKeyManagerWrapper
  extends X509ExtendedKeyManager
{
  private static final String ACME_TLS_PROTOCOL="acme-tls/1";
  private static final String ACME_ALIAS_PREFIX="_ACME_";
  
  private static final ClassLog log
    =ClassLog.getInstance(AcmeKeyManagerWrapper.class);
  private Level logLevel;
  private final X509ExtendedKeyManager delegate;
  private final AcmeCertManager certManager;
  
  
  private class AcmeEntry
  {
    private String alias;
    private Identifier identifier;
    private KeyPair keyPair;
    private X509Certificate cert;
  }

  /**
   * The entry of each domain's latest challenge, by alias. Read on the
   *   handshake threads while the poller adds to it.
   */
  private final ConcurrentHashMap<String,AcmeEntry> acmeEntries
    = new ConcurrentHashMap<>();
  
  private PrivateKey privateKey;
  private X509Certificate[] certificateChain;
  
  
  public AcmeKeyManagerWrapper(X509ExtendedKeyManager delegate,AcmeCertManager certManager)
  { 
    this.delegate=delegate;
    this.certManager=certManager;
    this.logLevel=certManager.logLevel;
    if (logLevel.isFine())
    { log.fine(this.toString()+": Wrapping KeyManager "+delegate);
    }
  }
  
  /**
   * Add the key and certificate that answer a challenge, in place of those of
   *   any earlier challenge for the domain
   */
  public void addAcmeEntry(String domain,Identifier identifier,KeyPair kp,X509Certificate cert)
  {
    AcmeEntry entry = new AcmeEntry();
    entry.identifier=identifier;
    entry.keyPair=kp;
    entry.cert=cert;
    entry.alias=toAcmeAlias(kp.getPublic().getAlgorithm(),domain);
    acmeEntries.put(entry.alias,entry);
    
    if (logLevel.isFine())
    { 
      log.fine("ALPN01 identifier is "+identifier);
      log.fine("Key algorithm is "+kp.getPublic().getAlgorithm());
      log.fine("Added ACME entry "+entry.alias);
    }
  }

  /**
   * Common method to use custom alias for acme-tls/1 protocol in ALPN
   * 
   * @param hs
   * @param applicationProtocol
   * @return
   */
  private String chooseAcmeAlias
    (ExtendedSSLSession hs,String keyType)
  {
    List<SNIServerName> sni = hs.getRequestedServerNames();

    if (logLevel.isFine())
    {
      log.fine("HandshakeSession.protocol: "+hs.getProtocol());
      log.fine("keyType: "+keyType);
      
      if (sni.isEmpty())
      { log.fine("No SNI for request");
      }
    }

    if (sni.isEmpty())
    { return null;
    }
    
    for (SNIServerName sn:sni)
    { 
      SNIHostName hostName=(SNIHostName) sn;
      if (logLevel.isFine())
      {
        log.fine("Requested server "+hostName.getAsciiName());
        log.fine("Encoded="+ByteArrayToHex.instance().toString(sn.getEncoded()));
      }
      return toAcmeAlias(keyType,hostName.getAsciiName());
    }
    return null;
  }
  
  private String toAcmeAlias(String keyType,String hostName)
  { return ACME_ALIAS_PREFIX+keyType+"_"+hostName;
  }
  
  @Override    
  public String chooseEngineServerAlias(String keyType, Principal[] issuers, SSLEngine engine)
  {
    if (ACME_TLS_PROTOCOL.equals
        (engine.getHandshakeApplicationProtocol())
      )
    { 
      String sa=chooseAcmeAlias((ExtendedSSLSession) engine.getHandshakeSession(),keyType);
      if (logLevel.isFine())
      { log.fine("ACME serverAlias: ["+sa+"] for "+keyType+": "+ArrayUtil.format(issuers,"\"",","));
      }
      return sa;
    }
    else 
    {
      String sa=delegate.chooseEngineServerAlias(keyType, issuers, engine);
      if (logLevel.isFine())
      { log.fine("serverAlias: ["+sa+"] for "+keyType+": "+ArrayUtil.format(issuers,"\"",","));
      }
      return sa;
    }  
  }

  @Override
  public String chooseEngineClientAlias(String[] keyTypes, Principal[] issuers, SSLEngine engine)
  { return delegate.chooseEngineClientAlias(keyTypes, issuers, engine);
  }

  @Override
  public String[] getClientAliases(
    String keyType,
    Principal[] issuers)
  { return delegate.getClientAliases(keyType, issuers);
  }

  @Override
  public String chooseClientAlias(
    String[] keyType,
    Principal[] issuers,
    Socket socket)
  { return delegate.chooseClientAlias(keyType, issuers, socket);
  }

  public String[] getAcmeAliases(String keyType)
  {
    ArrayList<String> ret=new ArrayList<>();
    for (AcmeEntry entry:acmeEntries.values())
    { 
      if (keyType.equals(entry.keyPair.getPublic().getAlgorithm()))
      { ret.add(entry.alias);
      }
    }
    return ret.toArray(new String[ret.size()]);
  }
  
  @Override
  public String[] getServerAliases(
    String keyType,
    Principal[] issuers)
  { 
    return ArrayUtil.concat
     (getAcmeAliases(keyType)
     ,delegate.getServerAliases(keyType, issuers)
     );
  }

  @Override
  public String chooseServerAlias(
    String keyType,
    Principal[] issuers,
    Socket socket)
  { 
    if (ACME_TLS_PROTOCOL.equals
         (((SSLSocket) socket).getHandshakeApplicationProtocol())
       )
    { 
      String sa=chooseAcmeAlias
          ((ExtendedSSLSession) ((SSLSocket) socket).getHandshakeSession()
          ,keyType
          );
      if (logLevel.isFine())
      { log.fine("ACME serverAlias: ["+sa+"] for "+keyType+": "+ArrayUtil.format(issuers,"\"",","));
      }
      return sa;
    }
    else 
    {
      String sa=delegate.chooseServerAlias(keyType, issuers, socket);
      if (logLevel.isFine())
      { log.fine("serverAlias: ["+sa+"] for "+keyType+": "+ArrayUtil.format(issuers,"\"",","));
      }
      return sa;
    }
    
  }

  void setCertificateChain(String alias,X509Certificate[] certificateChain)
  { this.certificateChain=certificateChain;
  }
  
  AcmeEntry findAcmeEntry(String alias)
  { return acmeEntries.get(alias);
  }
  
  @Override
  public X509Certificate[] getCertificateChain(
    String alias)
  { 
    if (alias.startsWith(ACME_ALIAS_PREFIX))
    { 
      AcmeEntry entry=findAcmeEntry(alias);
      if (entry!=null)
      {
        if (logLevel.isFine())
        { log.fine("Returning alpn cert for "+alias);
        }
        return  new X509Certificate[] {entry.cert};
      }
      return null;
    }
    
    if (logLevel.isFine())
    { log.fine("Returning certificate chain for: "+alias);
    }
    
    if (this.certificateChain!=null)
    { return this.certificateChain;
    }

    return delegate.getCertificateChain(alias);
  }

  void setPrivateKey(String alias,PrivateKey privateKey)
  { this.privateKey=privateKey;
  }
  
  @Override
  public PrivateKey getPrivateKey(
    String alias)
  { 
    if (alias.startsWith(ACME_ALIAS_PREFIX))
    { 
      AcmeEntry entry=findAcmeEntry(alias);
      if (entry!=null)
      {
        if (logLevel.isFine())
        { log.fine("Returning alpn private key for "+alias);
        }
        return entry.keyPair.getPrivate();
      }
      return null;
    }
      
    
    if (logLevel.isFine())
    { log.fine("Returning private key for: "+alias);
    }

    if (this.privateKey!=null)
    { return this.privateKey;
    }

    return delegate.getPrivateKey(alias);
  }
  

}
