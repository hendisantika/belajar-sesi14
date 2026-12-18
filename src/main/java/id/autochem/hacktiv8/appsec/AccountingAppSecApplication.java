package id.autochem.hacktiv8.appsec;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class AccountingAppSecApplication {

    public static void main(String[] args) {
        SpringApplication.run(AccountingAppSecApplication.class, args);
    }
}
