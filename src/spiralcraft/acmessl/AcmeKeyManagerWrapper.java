package spiralcraft.acmessl;

import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.List;

import javax.net.ssl.ExtendedSSLSession;
import javax.net.ssl.SNIServerName;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.X509ExtendedKeyManager;

import org.shredzone.acme4j.Identifier;

import spiralcraft.log.ClassLog;
import spiralcraft.log.Level;
import spiralcraft.util.string.ByteArrayToHex;

public class AcmeKeyManagerWrapper
  extends X509ExtendedKeyManager
{
  private static final ClassLog log
    =ClassLog.getInstance(AcmeKeyManagerWrapper.class);
  private Level logLevel;
  private final X509ExtendedKeyManager delegate;
  private final AcmeCertManager certManager;
  
  private Identifier alpn01Identifier;
  private KeyPair alpn01KeyPair;
  private X509Certificate alpn01Cert;
  private String alpnDomain;
  private String alpnAlias="ALPN_ALIAS";
  
  private PrivateKey privateKey;
  private X509Certificate[] certificateChain;
  
  public AcmeKeyManagerWrapper(X509ExtendedKeyManager delegate,AcmeCertManager certManager)
  { 
    this.delegate=delegate;
    this.certManager=certManager;
    this.logLevel=certManager.logLevel;
  }
  
  public void addAlpn01Entry(String domain,Identifier identifier,KeyPair kp,X509Certificate cert)
  {
    this.alpnDomain=domain;
    this.alpn01Identifier=identifier;
    this.alpn01KeyPair=kp;
    this.alpn01Cert=cert;
    if (logLevel.isFine())
    { log.fine("ALPN01 identifier is "+identifier);
    }
  }

  /**
   * Common method to use custom alias for acme-tls/1 protocol in ALPN
   * 
   * @param hs
   * @param applicationProtocol
   * @return
   */
  private String chooseServerAliasFromHandshakeSession
    (ExtendedSSLSession hs,String applicationProtocol)
  {
    List<SNIServerName> sni = hs.getRequestedServerNames();
    if (logLevel.isFine())
    {
      log.fine("HandshakeSession.protocol: "+hs.getProtocol());
      log.fine("handshakeApplicationProtocol: "+applicationProtocol);
    }
    for (SNIServerName sn:sni)
    { 
      if (logLevel.isFine())
      {
        log.fine("Requested server "+sn);
        log.fine("Encoded="+ByteArrayToHex.instance().toString(sn.getEncoded()));
      }
      if (Arrays.equals(sn.getEncoded(),alpnDomain.getBytes(StandardCharsets.UTF_8)))
      { 
        if (logLevel.isFine())
        { log.fine("Request matches ALPN domain "+alpnDomain);
        }
        if ("acme-tls/1".equals(applicationProtocol))
        { 
          if (logLevel.isFine())
          { log.fine("Using acme-tls/1 protocol");
          }
          // TODO: Notify CertManager that we received an acme-tls/1 request
          //       We may want to verify this request even though we are expecting it
          return alpnAlias;
        }
      }
    }
    return null;
  }
  
  @Override    
  public String chooseEngineServerAlias(String keyType, Principal[] issuers, SSLEngine engine)
  {
    if (logLevel.isFine())
    { log.fine("SSLEngine.handshakeSession: "+engine.getHandshakeSession());
    }
    String ap=engine.getHandshakeApplicationProtocol();
    if( engine.getHandshakeSession() instanceof ExtendedSSLSession )
    {
      String alias=chooseServerAliasFromHandshakeSession
          ((ExtendedSSLSession) engine.getHandshakeSession()
          ,ap
          );
      if (alias!=null)
      { return alias;
      }
                  // select the proper certificate alias based on SNI here
    }
    return delegate.chooseEngineServerAlias(keyType, issuers, engine);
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

  @Override
  public String[] getServerAliases(
    String keyType,
    Principal[] issuers)
  { return delegate.getServerAliases(keyType, issuers);
  }

  @Override
  public String chooseServerAlias(
    String keyType,
    Principal[] issuers,
    Socket socket)
  { 
    SSLSession session=((SSLSocket) socket).getHandshakeSession();
    if( session instanceof ExtendedSSLSession )
    {
      String ap=((SSLSocket) socket).getHandshakeApplicationProtocol();
      String alias=chooseServerAliasFromHandshakeSession((ExtendedSSLSession) session,ap);
      if (alias!=null)
      { return alias;
      }
                  // select the proper certificate alias based on SNI here
    }    
    String sa=delegate.chooseServerAlias(keyType, issuers, socket);
    if (logLevel.isFine())
    { log.fine("serverAlias: ["+sa+"] for "+keyType);
    }
    return sa;
  }

  void setCertificateChain(String alias,X509Certificate[] certificateChain)
  { this.certificateChain=certificateChain;
  }
  
  @Override
  public X509Certificate[] getCertificateChain(
    String alias)
  { 
    if (alias==alpnAlias)
    { 
      if (logLevel.isFine())
      { log.fine("Returning alpn cert");
      }
      return  new X509Certificate[] {this.alpn01Cert};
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
    if (alias==alpnAlias)
    {
      if (logLevel.isFine())
      { log.fine("Returning alpn private key");
      }
      if (this.alpn01KeyPair!=null)
      { return this.alpn01KeyPair.getPrivate();
      }
      else
      { 
        log.warning("alpn01KeyPair is null for alpnAlias "+alias);
        return null;
      }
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
